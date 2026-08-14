/**
 * dsh-plugin-finder — 在会话内搜索并审查 GitHub 上的社区 DSH 插件。
 *
 * 注册两个工具：
 * - `search_dsh_plugins`：实时搜索 GitHub 公开 `dsh-plugin` topic（按 star 排序，
 *   排除官方 deepseek-ai 组织），附带一键安装命令。
 * - `audit_dsh_plugin`：下载指定仓库到工作区沙盒，检测 bundle 清单，扫描危险
 *   模式（进程执行/动态执行/密钥/文件写入/网络/危险命令/动态导入），生成
 *   "试用 → 转正式" 安装计划。
 *
 * 零运行时依赖（v0.3.0）：
 * 不 import 任何 @deepseek-ai/* 包。工具定义按 defineTool 编译产物的规范形状
 * 手工构造（parameters 为 JSON Schema；output.schema 用对象级 required 数组），
 * 直接交给 ctx.tools.register。这样正式安装时不会在进程里引入第二套框架包
 * 实例（双包冲突会打崩启动，v0.2.x 已验证教训）。
 *
 * 传输：ctx.shell + curl（本部署禁用 fetch provider 防 SSRF；curl 走与 bash
 * 工具相同的沙箱/审批链路）。纯只读：不安装、不修改任何插件或配置。
 */
export const name = 'dsh-plugin-finder';
export const inject = ['tools'];

const CACHE_TTL_MS = 5 * 60 * 1000;
const AUDIT_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const AUDIT_MAX_EXTRACT_KB = 204800; // 200MB
const searchCache = new Map();

/** RFC 3986 百分号编码（不依赖 encodeURIComponent 的可用性）。 */
function enc(input) {
  const bytes = new TextEncoder().encode(String(input));
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const c = String.fromCharCode(bytes[i]);
    if (/[A-Za-z0-9\-_.~]/.test(c)) out += c;
    else out += '%' + bytes[i].toString(16).toUpperCase().padStart(2, '0');
  }
  return out;
}

/** 组装 GitHub 搜索查询：固定 topic + 排除官方 + 用户关键词（AND）。 */
function buildQuery(keywords) {
  const parts = ['topic:dsh-plugin', '-org:deepseek-ai'];
  for (const kw of keywords) {
    const t = kw.trim();
    if (t) parts.push(enc(t));
  }
  return parts.join('+');
}

/** 执行一条 shell 命令（与 bash 工具相同的沙箱/审批链路）。 */
async function shellRun(ctx, exec, command, timeoutMs) {
  const shell = ctx.get('shell');
  if (shell === undefined) throw new Error('shell 服务不可用');
  const sandboxPolicy = ctx.get('sandboxPolicy');
  const policy = sandboxPolicy === undefined
    ? undefined
    : sandboxPolicy.resolve(exec.agent === void 0 ? {} : { session: exec.agent.session });
  const result = await shell.run(shell.resolve({
    command,
    timeoutMs,
    signal: exec.signal,
    ...(policy !== void 0 ? { sandboxPolicy: policy } : {}),
  }));
  if (result.aborted) throw new Error('操作被取消');
  if (result.sandbox && result.sandbox.denied) {
    throw new Error('沙箱拒绝了操作：' + (result.sandbox.enforcement || 'unknown'));
  }
  if (result.exitCode !== 0) {
    throw new Error('命令失败：' + (result.stderr ? result.stderr.text : `exit ${result.exitCode}`));
  }
  return result.stdout.text;
}

/** 审查扫描的危险模式（命中仅代表需人工复核，不代表恶意）。 */
const AUDIT_PATTERNS = [
  ['进程执行', 'child_process|spawn|execSync|exec\\('],
  ['动态执行', 'eval\\(|new Function'],
  ['密钥/环境变量', 'process\\.env|api[_-]?key|secret|password|passwd|[_-]token([_-]|$)'],
  ['文件写入/删除', 'writeFile|appendFile|unlink|rmdir|rm -rf|chmod|chown'],
  ['网络访问', 'fetch\\(|https?://|WebSocket|net\\.connect'],
  ['危险命令', 'rm -rf|sudo |base64 -d|chmod \\+x'],
  ['动态导入', 'require\\(|import\\('],
];

function renderSearchText(value) {
  if (!value.results.length) {
    return '没有找到匹配的 DSH 插件。试试更宽泛的关键词，或浏览精选列表 https://awesome-dsh-plugin.com';
  }
  const lines = value.results.map(
    (m, i) =>
      `${i + 1}. ${m.name} ★${m.stars}（最近更新 ${m.pushed}）\n` +
      `   ${m.description}\n` +
      `   ${m.url}\n` +
      `   install: ${m.install}`
  );
  return lines.join('\n\n') + (value.note ? `\n\n${value.note}` : '');
}

function renderAuditText(value) {
  const lines = [
    `审查对象：${value.repo}`,
    `本地路径：${value.path}`,
    `文件数：${value.fileCount}，大小：${value.sizeKb} KB，入口：${value.entry}`,
    `安装清单：${value.manifestNote}`,
  ];
  if (value.patchRows) lines.push(`bundle patch 内容：\n${value.patchRows}`);
  if (value.risk.length) {
    lines.push('风险标记（命中需人工复核，不代表恶意）：');
    for (const r of value.risk) {
      lines.push(`  • ${r.category}（${r.count} 个文件）：${r.files.join(', ')}`);
    }
  } else {
    lines.push('风险标记：未发现常见危险模式');
  }
  if (value.excerpt) lines.push(`入口源码摘录：\n${value.excerpt}`);
  lines.push(`\n${value.installPlan}`);
  return lines.join('\n');
}

function buildInstallPlan(repo, hasManifest, patchRows, pkg) {
  if (!hasManifest) {
    return '安装计划：未发现可安装清单（dsh.bundle）——此仓库可能只是源码/教程，无法直接安装。' +
      '建议仅作参考，或 fork 后补上 bundle manifest 再走安装流程。';
  }
  const idMatch = patchRows.match(/- id:\s*([^\s]+)/);
  const nameMatch = patchRows.match(/name:\s*['"]?([^'"\s]+)/);
  const pid = idMatch ? idMatch[1] : 'plugin-id';
  const pname = nameMatch ? nameMatch[1] : (pkg && pkg.name) || repo;
  return [
    '安装计划（先试用，OK 再转正式）：',
    '1) 试用（隔离、零配置）：让 agent 在会话内以动态 Cordis 插件复刻该工具——进程内生效、重启即失效、一键停止。',
    `2) 转正式（需审批 + 重启 dsh web）：`,
    `   cd ~/.dsh/profiles/web && pnpm add github:${repo}`,
    `   在 ~/.dsh/profiles/web/cordis.patch.yml 追加：`,
    `     - id: ${pid}`,
    `       name: '${pname}'`,
    `3) 回滚：删除上述两行并执行 pnpm remove ${pname}，重启 dsh web 即还原。`,
  ].join('\n');
}

export function apply(ctx) {
  const searchTool = {
    name: 'search_dsh_plugins',
    description:
      '搜索 GitHub 上的社区 DeepSeek Harness (DSH) 插件（公开 `dsh-plugin` topic，按 star 排序，' +
      '排除官方 deepseek-ai 组织）。返回插件名、star 数、最近更新时间、简介和 `dsh plugin add` 安装命令。' +
      '当用户想找插件、或问"有没有 xxx 功能的插件"时使用。插件都是第三方代码——建议安装前先看源码。',
    parameters: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description: '能力关键词，如 "wechat notifications"、"TUI"、"跨会话记忆"；留空则返回最热插件',
        },
        limit: {
          type: 'number',
          description: '最大返回条数（默认 8，上限 20）',
        },
      },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          results: {
            type: 'array',
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                name: { type: 'string' },
                url: { type: 'string' },
                description: { type: 'string' },
                stars: { type: 'integer' },
                pushed: { type: 'string' },
                issues: { type: 'integer' },
                install: { type: 'string' },
              },
              required: ['name', 'url', 'description', 'stars', 'pushed', 'issues', 'install'],
            },
          },
          note: { type: 'string' },
        },
        required: ['results', 'note'],
      },
      render: (_args, value) => [{ type: 'text', text: renderSearchText(value) }],
    },
    timeoutMs: 30000,
    async execute(args, exec) {
      const limit = Math.max(1, Math.min(args.limit === undefined ? 8 : args.limit, 20));
      const cacheKey = `${args.query || ''}|${limit}`;
      const hit = searchCache.get(cacheKey);
      if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.data;

      const keywords = (args.query || '').split(/\s+/).filter(Boolean).slice(0, 6);
      const q = buildQuery(keywords);
      const command =
        "curl -sS -m 15 -H 'User-Agent: dsh-plugin-finder/1.0' " +
        `'https://api.github.com/search/repositories?q=${q}&sort=stars&order=desc&per_page=${limit}'`;

      const out = await shellRun(ctx, exec, command, 20000);
      let parsed;
      try {
        parsed = JSON.parse(out);
      } catch {
        throw new Error('GitHub 返回了非 JSON 响应');
      }
      if (!parsed || !Array.isArray(parsed.items)) {
        throw new Error('GitHub 搜索失败：' + (parsed && parsed.message ? parsed.message : '未知错误'));
      }

      const data = {
        results: parsed.items.slice(0, limit).map((it) => ({
          name: it.full_name,
          url: it.html_url,
          description: (it.description || '').slice(0, 200),
          stars: it.stargazers_count,
          pushed: (it.pushed_at || '').slice(0, 10),
          issues: it.open_issues_count,
          install: `dsh plugin --profile web add github:${it.full_name}`,
        })),
        note: 'GitHub `dsh-plugin` topic 实时搜索，按 star 排序。所有插件均为第三方代码——安装前请审阅源码并固定 commit。精选列表见 https://awesome-dsh-plugin.com',
      };
      searchCache.set(cacheKey, { at: Date.now(), data });
      return data;
    },
  };

  const auditTool = {
    name: 'audit_dsh_plugin',
    description:
      '审查一个 GitHub 上的 DSH 插件仓库：下载源码到工作区沙盒、检测 dsh.bundle 安装清单、' +
      '扫描危险模式（进程执行/动态执行/密钥环境变量/文件写入/网络/危险命令/动态导入）、' +
      '输出入口源码摘录和"试用→转正式"安装计划。' +
      '在安装任何第三方插件前使用。只读操作，不安装任何东西。',
    parameters: {
      type: 'object',
      properties: {
        repo: {
          type: 'string',
          description: 'GitHub 仓库，格式 owner/name，如 "Jesse-njx/dsh-chatnode-wechat"',
        },
        refresh: {
          type: 'boolean',
          description: '强制重新下载源码（默认使用 24 小时内缓存）',
        },
      },
      required: ['repo'],
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          repo: { type: 'string' },
          path: { type: 'string' },
          fileCount: { type: 'integer' },
          sizeKb: { type: 'integer' },
          hasManifest: { type: 'boolean' },
          manifestNote: { type: 'string' },
          entry: { type: 'string' },
          patchRows: { type: 'string' },
          risk: {
            type: 'array',
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                category: { type: 'string' },
                count: { type: 'integer' },
                files: { type: 'array', items: { type: 'string' } },
              },
              required: ['category', 'count', 'files'],
            },
          },
          excerpt: { type: 'string' },
          installPlan: { type: 'string' },
        },
        required: ['repo', 'path', 'fileCount', 'sizeKb', 'hasManifest', 'manifestNote', 'entry', 'patchRows', 'risk', 'excerpt', 'installPlan'],
      },
      render: (_args, value) => [{ type: 'text', text: renderAuditText(value) }],
    },
    timeoutMs: 120000,
    async execute(args, exec) {
      let repo = String(args.repo || '')
        .trim()
        .replace(/^https?:\/\/github\.com\//, '')
        .replace(/\.git$/, '')
        .replace(/\/$/, '');
      if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
        throw new Error('仓库格式应为 owner/name，例如 Jesse-njx/dsh-chatnode-wechat');
      }

      const sandboxPolicy = ctx.get('sandboxPolicy');
      const policy = sandboxPolicy === undefined
        ? undefined
        : sandboxPolicy.resolve(exec.agent === void 0 ? {} : { session: exec.agent.session });
      const root = (policy && policy.workspaceRoot) || '.';
      const dir = `${root}/.dsh-plugin-cache/${repo.replace('/', '__')}`;
      const q = (s) => `'${s}'`;

      // 1. 下载 + 解压（缓存 24h，refresh 强制重下；curl 限时 60s、限大小 50MB）
      const staleProbe = await shellRun(
        ctx, exec,
        `test -f ${q(`${dir}/.ok`)} && cat ${q(`${dir}/.fetched`)} 2>/dev/null || true`,
        8000
      ).catch(() => '');
      const fetchedTs = parseInt((staleProbe || '').trim(), 10);
      const needFetch = args.refresh === true || !Number.isFinite(fetchedTs) || Date.now() - fetchedTs > AUDIT_CACHE_TTL_MS;
      const chain =
        `mkdir -p ${q(dir)}` +
        (needFetch ? ` && rm -rf ${q(`${dir}/`)}*` : '') +
        ` && if [ ! -f ${q(`${dir}/.ok`)} ]; then ` +
        `curl -sSL -m 60 --max-filesize 52428800 ${q(`https://codeload.github.com/${repo}/tar.gz/HEAD`)} -o ${q(`${dir}/src.tgz`)}` +
        ` && tar -xzf ${q(`${dir}/src.tgz`)} -C ${q(dir)} --strip-components=1` +
        ` && touch ${q(`${dir}/.ok`)} && date +%s > ${q(`${dir}/.fetched`)}; fi`;
      await shellRun(ctx, exec, chain, 90000);

      // 1b. 解压体积守卫：防压缩炸弹撑爆工作区（>200MB 自动清理并报错）
      const sizeGuard = await shellRun(ctx, exec, `du -sk ${q(dir)}`, 10000);
      const guardedKb = parseInt(sizeGuard.split('\t')[0], 10) || 0;
      if (guardedKb > AUDIT_MAX_EXTRACT_KB) {
        await shellRun(ctx, exec, `rm -rf ${q(dir)}`, 15000);
        throw new Error('仓库解压后超过 200MB（已清理）——疑似超大资源或压缩炸弹，请人工评估后再决定是否安装');
      }

      // 2. 文件清单与大小
      const filesText = await shellRun(
        ctx, exec,
        `find ${q(dir)} -type f -not -path '*/.*' | sed ${q(`s#${dir}/##`)} | head -150`,
        15000
      );
      const files = filesText.split('\n').map((s) => s.trim()).filter(Boolean);
      const sizeText = await shellRun(ctx, exec, `du -sk ${q(dir)}`, 10000);
      const sizeKb = parseInt(sizeText.split('\t')[0], 10) || 0;

      // 3. package.json / cordis.patch.yml / 入口摘录（入口自动回退）
      let pkg = null;
      let patchRows = '';
      let excerpt = '';
      if (files.includes('package.json')) {
        try {
          pkg = JSON.parse(await shellRun(ctx, exec, `cat ${q(`${dir}/package.json`)}`, 10000));
        } catch { /* 无法解析则跳过 */ }
      }
      for (const pf of ['cordis.patch.yml', 'cordis.patch.example.yml']) {
        if (files.includes(pf)) {
          patchRows = (await shellRun(ctx, exec, `cat ${q(`${dir}/${pf}`)}`, 10000)).slice(0, 600);
          break;
        }
      }
      const mainEntry = (pkg && typeof pkg.main === 'string' && pkg.main) || '';
      const entryCandidates = [mainEntry, 'lib/index.js', 'src/index.ts', 'src/index.js', 'index.ts', 'index.js']
        .filter((s) => s && !s.includes('..'));
      let entry = 'lib/index.js';
      for (const cand of entryCandidates) {
        const p = `${dir}/${cand.replace(/^\.\//, '')}`;
        try {
          const out = await shellRun(ctx, exec, `test -f ${q(p)} && head -c 1200 ${q(p)}`, 10000);
          if (out) { entry = cand; excerpt = out.slice(0, 1200); break; }
        } catch { /* 尝试下一个候选 */ }
      }

      // 4. 危险模式扫描
      const risk = [];
      for (const [category, pat] of AUDIT_PATTERNS) {
        const list = await shellRun(
          ctx, exec,
          `grep -rliE ${q(pat)} ${q(dir)} --include='*.js' --include='*.ts' --include='*.mjs' --include='*.cjs' 2>/dev/null` +
          ` | sed ${q(`s#${dir}/##`)} | head -6`,
          15000
        );
        const names = list.split('\n').map((s) => s.trim()).filter(Boolean);
        if (names.length) risk.push({ category, count: names.length, files: names });
      }

      // 5. 清单检测与安装计划
      const hasManifest = !!(pkg && pkg.dsh && pkg.dsh.bundle);
      const manifestNote = hasManifest
        ? '声明 dsh.bundle（可通过 dsh plugin add 安装）'
        : (patchRows.includes('- insert:')
          ? '含 cordis.patch.yml 但 package.json 未声明 dsh.bundle'
          : '未声明 bundle manifest——可能只是教程或源码，无法直接安装');

      return {
        repo,
        path: dir,
        fileCount: files.length,
        sizeKb,
        hasManifest,
        manifestNote,
        entry,
        patchRows,
        risk,
        excerpt,
        installPlan: buildInstallPlan(repo, hasManifest, patchRows, pkg),
      };
    },
  };

  const disposers = [];
  disposers.push(ctx.tools.register(searchTool));
  disposers.push(ctx.tools.register(auditTool));
  return () => {
    for (const d of disposers) d();
  };
}
