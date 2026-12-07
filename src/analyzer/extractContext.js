import fs from 'fs/promises';
import path from 'path';

const SKIP_DIRS = new Set([
    '.git',
    'node_modules',
    'vendor',
    'venv',
    '.venv',
    '__pycache__',
    'dist',
    'build',
    'out',
    '.next',
    '.nuxt',
    'coverage',
    'target',
    'downloads',
    'results'
]);

const SOURCE_EXT_RE = /\.(?:m?js|cjs|jsx|tsx?|vue|svelte|py|go|java|kt|scala|groovy|rs|rb|php|cs|fs|dart|swift|m|mm|c|cc|cpp|cxx|h|hpp|ex|exs)$/i;
const TEST_OR_EXAMPLE_RE = /(?:^|\/)(?:test|tests|__tests__|spec|specs|e2e|it|integration-tests?|benchmarks?|examples?|samples?|docs?|site|website|fixtures?|mocks?)\/|(?:(?:Test|Tests|Spec|IT|Benchmark)\.(?:java|kt|scala|groovy|cs|go|swift|cpp|cc|c)|\.(?:test|spec|e2e|bench)\.[^/]+|(?:^|\/)test_[^/]+\.py|_(?:test|spec)\.(?:go|py|rb|ex|exs))$/i;
const AUX_SCRIPT_RE = /(?:^|\/)(?:artifacts|scripts|seeds?|migrations?|tools?)\//i;
const MAX_FILE_BYTES = 512 * 1024;
const CALL_WINDOWS_PER_SNIPPET = 3;

function getMaxSnippetsPerVuln() {
    const val = Number(process.env.MAX_SNIPPETS_PER_VULN);
    return Number.isInteger(val) && val > 0 ? val : 25;
}

const ADVISORY_STOPWORDS = new Set([
    'about', 'after', 'affect', 'affected', 'affects', 'allow', 'allows', 'allowing', 'arbitrary',
    'attack', 'attacker', 'attackers', 'before', 'between', 'cause', 'causes', 'causing', 'certain',
    'code', 'could', 'craft', 'crafted', 'cve', 'data', 'denial', 'dependency', 'does', 'during',
    'error', 'execute', 'execution', 'exist', 'exists', 'file', 'files', 'fixed', 'from', 'function',
    'github', 'have', 'http', 'https', 'impact', 'improper', 'include', 'including', 'input', 'into',
    'issue', 'known', 'lead', 'leading', 'library', 'malicious', 'memory', 'method', 'more', 'only',
    'other', 'package', 'packages', 'patched', 'possible', 'prior', 'problem', 'project', 'remote',
    'request', 'requests', 'result', 'security', 'server', 'service', 'should', 'some', 'such',
    'that', 'their', 'there', 'these', 'this', 'through', 'under', 'upgrade', 'used', 'user',
    'users', 'using', 'validation', 'value', 'values', 'version', 'versions', 'via', 'vulnerability',
    'vulnerable', 'when', 'where', 'which', 'while', 'with', 'without'
]);

function extractAdvisoryKeywords(vuln) {
    const text = `${vuln?.title ?? ''}\n${vuln?.description ?? ''}`;
    const weights = new Map();
    const add = (tok, weight) => {
        const clean = tok.trim();
        if (clean.length < 3 || clean.length > 60) return;
        const lower = clean.toLowerCase();
        if (ADVISORY_STOPWORDS.has(lower) || /^\d+(?:\.\d+)*$/.test(lower)) return;
        const prev = weights.get(lower) ?? 0;
        if (weight > prev) weights.set(lower, weight);
    };

    // 1. 백틱(`...`) 내부 코드 심볼 최우선
    for (const m of text.matchAll(/`([^`\n]{2,60})`/g)) {
        for (const sub of m[1].split(/[^A-Za-z0-9_$.]+/)) {
            add(sub, 5);
        }
    }

    // 2. CamelCase / snake_case / dot-method 식별자
    for (const m of text.matchAll(/\b(?:[a-z]+[A-Z][A-Za-z0-9]*|[A-Z][a-z]+[A-Z][A-Za-z0-9]*|[a-z]+_[a-z0-9_]+)\b/g)) {
        add(m[0], 3);
    }

    // 3. 일반 기술 키워드
    for (const m of text.matchAll(/\b[A-Za-z][A-Za-z0-9_-]{3,40}\b/g)) {
        add(m[0], 1);
    }

    return [...weights.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 30);
}

function selectPrioritizedSnippets(snippets, vuln, maxCount) {
    if (snippets.length <= maxCount) {
        return {
            selected: snippets,
            totalMatchedSnippets: snippets.length,
            truncatedSnippets: 0
        };
    }

    const keywords = extractAdvisoryKeywords(vuln);
    const scored = snippets.map((s, idx) => {
        const hay = `${s.file}\n${s.codeBlock}`.toLowerCase();
        let score = AUX_SCRIPT_RE.test(s.file) ? 0 : 2;
        for (const [kw, weight] of keywords) {
            if (hay.includes(kw)) score += weight;
        }
        return { snippet: s, score, idx };
    });

    scored.sort((a, b) => b.score - a.score || a.idx - b.idx);
    const selected = scored.slice(0, maxCount).map((entry, idx) => ({
        ...entry.snippet,
        id: idx + 1
    }));

    return {
        selected,
        totalMatchedSnippets: snippets.length,
        truncatedSnippets: snippets.length - selected.length
    };
}

function isSelfPackageMatch(pkgName, pkgVersion, repoName) {
    const cleanRepo = String(repoName ?? '').trim().toLowerCase().replace(/[-_.]+/g, '');
    if (!cleanRepo) return false;
    const rawArtifact = String(pkgName ?? '').split(':').pop()?.split('/').pop() ?? '';
    const cleanPkg = rawArtifact.trim().toLowerCase().replace(/[-_.]+/g, '');
    if (!cleanPkg) return false;

    const nameMatches = cleanPkg === cleanRepo;
    if (!nameMatches) return false;

    const ver = String(pkgVersion ?? '').trim().toLowerCase();
    return ver === '' || ver === '0' || ver === '0.0.0' || ver.startsWith('0.0.0-') || ver.includes('snapshot');
}

const ECOSYSTEM_SOURCE_EXTS = {
    npm: new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.vue', '.svelte']),
    pypi: new Set(['.py']),
    go: new Set(['.go']),
    maven: new Set(['.java', '.kt', '.scala', '.groovy']),
    cargo: new Set(['.rs']),
    rubygems: new Set(['.rb']),
    composer: new Set(['.php']),
    nuget: new Set(['.cs', '.fs']),
    pub: new Set(['.dart']),
    swift: new Set(['.swift', '.m', '.mm', '.h']),
    conan: new Set(['.c', '.cc', '.cpp', '.cxx', '.h', '.hpp']),
    hex: new Set(['.ex', '.exs'])
};

const PYPI_IMPORT_ALIASES = {
    'attrs': ['attr'],
    'beautifulsoup4': ['bs4'],
    'dnspython': ['dns'],
    'google-auth': ['google'],
    'mysqlclient': ['MySQLdb'],
    'opencv-python': ['cv2'],
    'opencv-python-headless': ['cv2'],
    'pillow': ['PIL'],
    'protobuf': ['google'],
    'psycopg2-binary': ['psycopg2'],
    'pycryptodome': ['Crypto'],
    'pycryptodomex': ['Cryptodome'],
    'pyjwt': ['jwt'],
    'pyopenssl': ['OpenSSL'],
    'python-dateutil': ['dateutil'],
    'python-dotenv': ['dotenv'],
    'python-jose': ['jose'],
    'python-multipart': ['multipart'],
    'pyyaml': ['yaml'],
    'scikit-learn': ['sklearn']
};

function escapeRegExp(str) {
    return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function normalizeEcosystem(eco) {
    const v = String(eco ?? '').toLowerCase();
    if (v.includes('npm') || v.includes('yarn') || v.includes('pnpm') || v.includes('node') || v.includes('javascript')) return 'npm';
    if (v.includes('pypi') || v.includes('pip') || v.includes('poetry') || v.includes('python') || v.includes('uv') || v.includes('conda')) return 'pypi';
    if (v === 'go' || v.includes('golang') || v.includes('gomod') || v.includes('go-module') || v.includes('gobinary')) return 'go';
    if (v.includes('maven') || v.includes('gradle') || v.includes('java') || v.includes('pom') || v.includes('jar') || v.includes('sbt') || v.includes('scala') || v.includes('groovy')) return 'maven';
    if (v.includes('cargo') || v.includes('crates') || v.includes('rust')) return 'cargo';
    if (v.includes('gem') || v.includes('bundler') || v.includes('ruby')) return 'rubygems';
    if (v.includes('composer') || v.includes('packagist') || v.includes('php')) return 'composer';
    if (v.includes('nuget') || v.includes('dotnet') || v.includes('csharp')) return 'nuget';
    if (v === 'pub' || v.includes('dart') || v.includes('flutter')) return 'pub';
    if (v.includes('swift') || v.includes('cocoapods') || v.includes('xcode')) return 'swift';
    if (v.includes('conan') || v === 'cpp' || v === 'c++') return 'conan';
    if (v === 'mix' || v === 'hex' || v.includes('elixir') || v.includes('erlang')) return 'hex';
    return v || 'unknown';
}

// 대상 저장소를 1회 순회해 소스 파일 인덱스를 메모리에 구성
export async function buildRepoIndex(repoDir) {
    const sourceFiles = [];

    async function walk(currentDir) {
        const entries = await fs.readdir(currentDir, { withFileTypes: true }).catch(() => []);
        for (const entry of entries) {
            const fullPath = path.join(currentDir, entry.name);
            if (entry.isDirectory()) {
                if (!SKIP_DIRS.has(entry.name)) {
                    await walk(fullPath);
                }
                continue;
            }
            if (!entry.isFile()) continue;

            const relPath = path.relative(repoDir, fullPath).replaceAll('\\', '/');

            if (!SOURCE_EXT_RE.test(entry.name) || entry.name.endsWith('.min.js') || entry.name.endsWith('.d.ts')) {
                continue;
            }
            // 테스트·예제·벤치마크·문서 파일은 런타임 배포 대상이 아니므로 인덱싱에서 제외
            if (TEST_OR_EXAMPLE_RE.test(relPath)) {
                continue;
            }

            try {
                const stat = await fs.stat(fullPath);
                if (stat.size > MAX_FILE_BYTES) continue;
                const content = await fs.readFile(fullPath, 'utf-8');
                // 압축된 단일 행 번들 파일 제외
                if (content.length > 2000 && !content.includes('\n')) continue;

                sourceFiles.push({
                    relPath,
                    ext: path.extname(entry.name).toLowerCase(),
                    content,
                    lines: content.split(/\r?\n/)
                });
            }
            catch {
                // 읽기 실패 파일 건너뜀
            }
        }
    }

    await walk(repoDir);

    sourceFiles.sort((a, b) => a.relPath.localeCompare(b.relPath));

    return {
        repoDir,
        sourceFiles
    };
}

// 생태계별 import 매칭 정규식 및 로컬 식별자 추출기 생성
function buildImportMatchers(ecosystem, pkgName) {
    if (!pkgName) return null;

    if (ecosystem === 'npm') {
        const esc = escapeRegExp(pkgName);
        return {
            ecosystem,
            exts: new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.vue', '.svelte']),
            quickHint: pkgName,
            lineRegex: new RegExp(
                `(?:from\\s+['"]${esc}(?:\\/|['"])|require\\s*\\(\\s*['"]${esc}(?:\\/|['"])|import\\s*\\(\\s*['"]${esc}(?:\\/|['"])|import\\s+['"]${esc}(?:\\/|['"]))`
            ),
            extractLocals(stmtText) {
                const flat = String(stmtText).replace(/\s+/g, ' ');
                const locals = new Set();

                const defaultImport = flat.match(/\bimport\s+([A-Za-z_$][\w$]*)\s*(?:,|from\s)/);
                if (defaultImport && defaultImport[1] !== 'type') locals.add(defaultImport[1]);

                const nsImport = flat.match(/\bimport\s+\*\s+as\s+([A-Za-z_$][\w$]*)/);
                if (nsImport) locals.add(nsImport[1]);

                const namedImport = flat.match(/\bimport\s+(?:type\s+)?(?:[A-Za-z_$][\w$]*\s*,\s*)?\{([^}]+)\}\s*from\b/);
                if (namedImport) {
                    for (const part of namedImport[1].split(',')) {
                        const clean = part.trim().replace(/^type\s+/, '');
                        const alias = clean.split(/\s+as\s+/).pop()?.trim();
                        if (alias && /^[A-Za-z_$][\w$]*$/.test(alias)) locals.add(alias);
                    }
                }

                const cjsVar = flat.match(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(/);
                if (cjsVar) locals.add(cjsVar[1]);

                const cjsDestruct = flat.match(/(?:const|let|var)\s+\{([^}]+)\}\s*=\s*require\s*\(/);
                if (cjsDestruct) {
                    for (const part of cjsDestruct[1].split(',')) {
                        const alias = part.trim().split(':').pop()?.trim().split('=')[0]?.trim();
                        if (alias && /^[A-Za-z_$][\w$]*$/.test(alias)) locals.add(alias);
                    }
                }

                return [...locals].filter((id) => id.length >= 2 || id === '_' || id === '$');
            }
        };
    }

    if (ecosystem === 'pypi') {
        const lower = pkgName.toLowerCase();
        const canonHyphen = lower.replace(/[-_.]+/g, '-');
        const candidates = new Set([
            pkgName,
            pkgName.replaceAll('-', '_'),
            lower,
            lower.replaceAll('-', '_'),
            canonHyphen.replaceAll('-', '_'),
            ...(PYPI_IMPORT_ALIASES[lower] ?? []),
            ...(PYPI_IMPORT_ALIASES[canonHyphen] ?? [])
        ]);
        const pattern = [...candidates].map(escapeRegExp).join('|');
        return {
            ecosystem,
            exts: new Set(['.py']),
            quickHint: null,
            lineRegex: new RegExp(`^\\s*(?:from\\s+(?:${pattern})(?:\\.|\\s)|import\\s+[^#]*\\b(?:${pattern})\\b)`),
            extractLocals(stmtText) {
                const flat = String(stmtText)
                    .replace(/#[^\n]*/g, '')
                    .replace(/\\\r?\n/g, ' ')
                    .replace(/\s+/g, ' ')
                    .trim();
                const locals = new Set();

                const fromMatch = flat.match(/^from\s+[\w.]+\s+import\s+(.+)$/);
                if (fromMatch) {
                    for (const part of fromMatch[1].replace(/[()]/g, '').split(',')) {
                        const alias = part.trim().split(/\s+as\s+/).pop()?.trim();
                        if (alias && /^[A-Za-z_]\w*$/.test(alias)) locals.add(alias);
                    }
                }
                const impMatch = flat.match(/^import\s+(.+)$/);
                if (impMatch) {
                    for (const part of impMatch[1].split(',')) {
                        const alias = part.trim().split(/\s+as\s+/).pop()?.trim().split('.')[0];
                        if (alias && /^[A-Za-z_]\w*$/.test(alias)) locals.add(alias);
                    }
                }
                return [...locals].filter((id) => id.length >= 2 || id === '_' || id === '$');
            }
        };
    }

    if (ecosystem === 'go') {
        if (pkgName === 'stdlib') return null;
        const esc = escapeRegExp(pkgName);
        const lastSeg = pkgName.split('/').pop()?.replace(/[^A-Za-z0-9_]/g, '') || '';
        return {
            ecosystem,
            exts: new Set(['.go']),
            quickHint: pkgName,
            lineRegex: new RegExp(`["\`]${esc}(?:\\/|["\`])`),
            extractLocals(stmtText) {
                const aliasMatch = String(stmtText).trim().match(/^([A-Za-z_]\w*)\s+["`]/);
                if (aliasMatch && aliasMatch[1] !== '_') return [aliasMatch[1]];
                return lastSeg ? [lastSeg] : [];
            }
        };
    }

    if (ecosystem === 'maven') {
        const [groupId = '', artifactId = ''] = pkgName.split(':');
        const prefixes = new Set();
        if (groupId) {
            prefixes.add(groupId);
            if (groupId.includes('-')) {
                prefixes.add(groupId.replaceAll('-', '.'));
                prefixes.add(groupId.replaceAll('-', ''));
            }
        }
        if (artifactId) {
            const dotArt = artifactId.replaceAll('-', '.');
            if (dotArt.includes('.')) {
                prefixes.add(dotArt);
                prefixes.add(`org.apache.${dotArt}`);
            }
        }
        if (prefixes.size === 0) return null;
        const pattern = [...prefixes].map(escapeRegExp).join('|');
        return {
            ecosystem,
            exts: ECOSYSTEM_SOURCE_EXTS.maven,
            quickHint: null,
            lineRegex: new RegExp(`^\\s*import\\s+(?:static\\s+)?(?:[\\w.]+\\.)?(?:${pattern})(?:\\.|\\s|;|$)`),
            extractLocals(stmtText) {
                const m = String(stmtText).trim().match(/\.([A-Za-z_]\w*)\s*;?$/);
                return m ? [m[1]] : [];
            }
        };
    }

    if (ecosystem === 'cargo') {
        const ident = escapeRegExp(pkgName.replaceAll('-', '_'));
        return {
            ecosystem,
            exts: ECOSYSTEM_SOURCE_EXTS.cargo,
            quickHint: null,
            lineRegex: new RegExp(`(?:\\buse\\s+${ident}\\b|\\b${ident}::)`),
            extractLocals: () => [pkgName.replaceAll('-', '_')]
        };
    }

    if (ecosystem === 'composer') {
        const parts = pkgName.split('/').filter(Boolean);
        const patterns = [];
        if (parts.length === 2) {
            const [vendor, pkg] = parts;
            const vEsc = escapeRegExp(vendor.replaceAll('-', ''));
            const pEsc = escapeRegExp(pkg.replaceAll('-', ''));
            patterns.push(`${escapeRegExp(vendor)}\\\\${escapeRegExp(pkg)}`);
            patterns.push(`${vEsc}\\\\${pEsc}`);
            patterns.push(`${escapeRegExp(vendor)}\\\\`);
        } else {
            patterns.push(escapeRegExp(pkgName.replaceAll('-', '')));
        }
        const union = [...new Set(patterns)].join('|');
        return {
            ecosystem,
            exts: ECOSYSTEM_SOURCE_EXTS.composer,
            quickHint: null,
            lineRegex: new RegExp(`(?:^\\s*use\\s+\\\\?(?:${union})|new\\s+\\\\?(?:${union})|\\\\(?:${union})\\\\)`, 'i'),
            extractLocals(stmtText) {
                const flat = String(stmtText).trim();
                const asMatch = flat.match(/\bas\s+([A-Za-z_]\w*)\s*;?$/i);
                if (asMatch) return [asMatch[1]];
                const classMatch = flat.match(/\\([A-Za-z_]\w*)\s*;?$/);
                return classMatch ? [classMatch[1]] : [];
            }
        };
    }

    if (ecosystem === 'rubygems') {
        const esc = escapeRegExp(pkgName);
        const underEsc = escapeRegExp(pkgName.replaceAll('-', '_'));
        const slashEsc = escapeRegExp(pkgName.replaceAll('-', '/'));
        const union = [...new Set([esc, underEsc, slashEsc])].join('|');
        return {
            ecosystem,
            exts: ECOSYSTEM_SOURCE_EXTS.rubygems,
            quickHint: null,
            lineRegex: new RegExp(`^\\s*require\\s*(?:\\(\\s*)?['"](?:${union})(?:\\/|['"])`),
            extractLocals: () => []
        };
    }

    if (ecosystem === 'nuget') {
        const segments = pkgName.split('.').filter(Boolean);
        const candidates = new Set([pkgName]);
        if (segments.length >= 2) {
            candidates.add(segments.slice(0, 2).join('.'));
        }
        const pattern = [...candidates].map(escapeRegExp).join('|');
        return {
            ecosystem,
            exts: ECOSYSTEM_SOURCE_EXTS.nuget,
            quickHint: null,
            lineRegex: new RegExp(`^\\s*(?:global\\s+)?(?:using|open)\\s+(?:static\\s+)?(?:[A-Za-z_]\\w*\\s*=\\s*)?(?:${pattern})(?:\\.|\\s|;|$)`),
            extractLocals(stmtText) {
                const flat = String(stmtText).trim();
                const alias = flat.match(/\busing\s+([A-Za-z_]\w*)\s*=/);
                if (alias) return [alias[1]];
                const seg = flat.replace(/;\s*$/, '').split('.').pop()?.trim();
                return seg && /^[A-Za-z_]\w*$/.test(seg) ? [seg] : [];
            }
        };
    }

    if (ecosystem === 'pub') {
        const esc = escapeRegExp(pkgName);
        return {
            ecosystem,
            exts: ECOSYSTEM_SOURCE_EXTS.pub,
            quickHint: `package:${pkgName}`,
            lineRegex: new RegExp(`^\\s*(?:import|export)\\s+['"]package:${esc}(?:\\/|['"])`),
            extractLocals(stmtText) {
                const m = String(stmtText).match(/\bas\s+([A-Za-z_$][\w$]*)/);
                return m ? [m[1]] : [];
            }
        };
    }

    if (ecosystem === 'swift') {
        const rawMod = pkgName.split('/').pop()?.replace(/\.git$/i, '') || pkgName;
        const candidates = new Set([rawMod, rawMod.replaceAll('-', '_'), rawMod.replaceAll('-', '')]);
        const pattern = [...candidates].filter(Boolean).map(escapeRegExp).join('|');
        return {
            ecosystem,
            exts: ECOSYSTEM_SOURCE_EXTS.swift,
            quickHint: null,
            lineRegex: new RegExp(`(?:^\\s*(?:@testable\\s+)?import\\s+(?:[a-z]+\\s+)?(?:${pattern})\\b|^\\s*#\\s*import\\s+[<"](?:${pattern})(?:\\/|\\.|[>"]))`, 'i'),
            extractLocals: () => [rawMod.replace(/[^A-Za-z0-9_]/g, '')].filter(Boolean)
        };
    }

    if (ecosystem === 'conan') {
        const base = pkgName.split('/')[0] || pkgName;
        const candidates = new Set([base, base.replaceAll('-', '_'), base.replace(/^lib/i, '')]);
        const pattern = [...candidates].filter(Boolean).map(escapeRegExp).join('|');
        return {
            ecosystem,
            exts: ECOSYSTEM_SOURCE_EXTS.conan,
            quickHint: null,
            lineRegex: new RegExp(`^\\s*#\\s*include\\s+[<"](?:[\\w./-]+\\/)?(?:${pattern})(?:\\/|\\.h|[>"])`, 'i'),
            extractLocals: () => []
        };
    }

    if (ecosystem === 'hex') {
        const parts = pkgName.split(/[-_]+/).filter(Boolean);
        const camel = parts.map((p) => p[0].toUpperCase() + p.slice(1)).join('');
        const dotted = parts.map((p) => p[0].toUpperCase() + p.slice(1)).join('.');
        const firstMod = parts[0] ? parts[0][0].toUpperCase() + parts[0].slice(1) : '';
        const candidates = new Set([camel, dotted, firstMod].filter(Boolean));
        const pattern = [...candidates].map(escapeRegExp).join('|');
        return {
            ecosystem,
            exts: ECOSYSTEM_SOURCE_EXTS.hex,
            quickHint: null,
            lineRegex: new RegExp(`(?:^\\s*(?:alias|import|use|require)\\s+(?:${pattern})(?:\\.|\\s|,|$)|\\b(?:${pattern})\\.)`),
            extractLocals(stmtText) {
                const asMatch = String(stmtText).match(/\bas:\s*([A-Z]\w*)/);
                if (asMatch) return [asMatch[1]];
                return camel ? [camel] : [];
            }
        };
    }

    const esc = escapeRegExp(pkgName);
    return {
        ecosystem,
        exts: null,
        quickHint: pkgName,
        lineRegex: new RegExp(`['"]${esc}['"]`),
        extractLocals: () => []
    };
}

// 줄이 주석인지 판별 (블록 주석 상태 포함)
function buildCommentLineMask(lines, ecosystem) {
    const mask = new Array(lines.length).fill(false);
    const usesHashComment = ecosystem === 'pypi' || ecosystem === 'rubygems' || ecosystem === 'hex';
    const usesCStyleComment = !usesHashComment;
    let inBlockComment = false;

    for (let i = 0; i < lines.length; i++) {
        const trimmed = lines[i].trim();
        if (!trimmed) continue;

        if (usesHashComment) {
            if (trimmed.startsWith('#')) mask[i] = true;
            continue;
        }

        if (usesCStyleComment) {
            if (inBlockComment) {
                mask[i] = true;
                if (trimmed.includes('*/')) inBlockComment = false;
                continue;
            }
            if (trimmed.startsWith('//') || trimmed.startsWith('*') || (ecosystem === 'composer' && trimmed.startsWith('#'))) {
                mask[i] = true;
                continue;
            }
            if (trimmed.startsWith('/*')) {
                mask[i] = true;
                if (!trimmed.includes('*/')) inBlockComment = true;
            }
        }
    }
    return mask;
}

// 멀티라인 import / require 문장의 시작~끝 줄 범위와 합쳐진 텍스트 복원
function resolveImportStatement(lines, matchIdx, ecosystem) {
    let start = matchIdx;
    let end = matchIdx;

    if (ecosystem === 'npm') {
        const cur = lines[matchIdx];
        // "} from 'pkg'" 또는 멀티라인 destructuring require('pkg') 처럼 윗줄에 시작 키워드가 있는 경우 역추적
        const looksIncomplete =
            (/\bfrom\s+['"]/.test(cur) && !/\bimport\b/.test(cur)) ||
            (/\brequire\s*\(/.test(cur) && /^\s*\}\s*=\s*require\b/.test(cur));

        if (looksIncomplete) {
            const minStart = Math.max(0, matchIdx - 30);
            for (let j = matchIdx - 1; j >= minStart; j--) {
                start = j;
                if (/\b(?:import|const|let|var)\b/.test(lines[j])) break;
                if (/[;{}]/.test(lines[j]) && !lines[j].includes('{')) break;
            }
        }
    } else if (ecosystem === 'pypi') {
        const cur = lines[matchIdx];
        if (cur.includes('(') && !cur.includes(')')) {
            const maxEnd = Math.min(lines.length - 1, matchIdx + 30);
            for (let j = matchIdx + 1; j <= maxEnd; j++) {
                end = j;
                if (lines[j].includes(')')) break;
            }
        } else if (cur.trimEnd().endsWith('\\')) {
            const maxEnd = Math.min(lines.length - 1, matchIdx + 15);
            for (let j = matchIdx + 1; j <= maxEnd; j++) {
                end = j;
                if (!lines[j].trimEnd().endsWith('\\')) break;
            }
        }
    }

    return {
        start,
        end,
        text: lines.slice(start, end + 1).join('\n')
    };
}

// 매칭된 파일에서 주석 제외 import + 전체 호출부 윈도우를 추출 (호출이 많으면 여러 스니펫으로 분할해 전수 보존)
function extractFileSnippets(file, matcher, matchedPackage) {
    const commentMask = buildCommentLineMask(file.lines, matcher.ecosystem);
    const importRanges = [];
    const importLineSet = new Set();
    const localIdents = new Set();

    for (let i = 0; i < file.lines.length; i++) {
        if (commentMask[i]) continue;
        if (!matcher.lineRegex.test(file.lines[i])) continue;

        const stmt = resolveImportStatement(file.lines, i, matcher.ecosystem);
        importRanges.push(stmt);
        for (let ln = stmt.start; ln <= stmt.end; ln++) {
            importLineSet.add(ln);
        }
        for (const id of matcher.extractLocals(stmt.text)) {
            localIdents.add(id);
        }
        if (stmt.end > i) i = stmt.end;
    }

    if (importRanges.length === 0) return [];

    // 식별자 실제 호출 라인 전체 탐색 (주석 및 import 자체 라인 제외)
    const callIndices = [];
    if (localIdents.size > 0) {
        const identPattern = [...localIdents].map(escapeRegExp).join('|');
        const identRe = new RegExp(`\\b(?:${identPattern})\\b`);
        for (let i = 0; i < file.lines.length; i++) {
            if (importLineSet.has(i) || commentMask[i]) continue;
            if (identRe.test(file.lines[i])) {
                callIndices.push(i);
            }
        }
    }

    const firstImp = importRanges[0];
    const formatWindow = (w) =>
        file.lines
            .slice(w.start, w.end + 1)
            .map((text, offset) => `${w.start + offset + 1}: ${text}`)
            .join('\n');

    // 호출부가 없으면 파일 내 모든 import/인라인 require 주변 문맥을 병합·분할해 전수 반환
    if (callIndices.length === 0) {
        const mergedImpWindows = [];
        for (const imp of importRanges) {
            const start = Math.max(0, imp.start - 2);
            const end = Math.min(file.lines.length - 1, imp.end + 10);
            const prev = mergedImpWindows[mergedImpWindows.length - 1];
            if (prev && start <= prev.end + 2) {
                prev.end = Math.max(prev.end, end);
            } else {
                mergedImpWindows.push({ start, end, focalIdx: imp.start });
            }
        }

        const impSnippets = [];
        for (let offset = 0; offset < mergedImpWindows.length; offset += CALL_WINDOWS_PER_SNIPPET) {
            const group = mergedImpWindows.slice(offset, offset + CALL_WINDOWS_PER_SNIPPET);
            const primaryFocalIdx = group[0].focalIdx;
            impSnippets.push({
                file: file.relPath,
                matchedPackage,
                focalLine: primaryFocalIdx + 1,
                focalCode: file.lines[primaryFocalIdx]?.trim() || '',
                fileLines: file.lines,
                codeBlock: group.map(formatWindow).join('\n  ...\n')
            });
        }
        return impSnippets;
    }

    // 모든 호출 라인을 인접 윈도우로 병합 (3곳 절단 없음)
    const mergedCallWindows = [];
    for (const callIdx of callIndices) {
        const start = Math.max(0, callIdx - 4);
        const end = Math.min(file.lines.length - 1, callIdx + 6);
        const prev = mergedCallWindows[mergedCallWindows.length - 1];
        if (prev && start <= prev.end + 2) {
            prev.end = Math.max(prev.end, end);
        } else {
            mergedCallWindows.push({ start, end, focalIdx: callIdx });
        }
    }

    const headerWindow = {
        start: Math.max(0, firstImp.start - 1),
        end: Math.min(file.lines.length - 1, firstImp.end + 2),
        focalIdx: firstImp.start
    };

    // 호출 윈도우를 CALL_WINDOWS_PER_SNIPPET(3)개씩 분할해 각 스니펫에 import 헤더 포함 (전수 분석 + 4K 컨텍스트 유지)
    const snippets = [];
    for (let offset = 0; offset < mergedCallWindows.length; offset += CALL_WINDOWS_PER_SNIPPET) {
        const group = mergedCallWindows.slice(offset, offset + CALL_WINDOWS_PER_SNIPPET);
        const windows = [];

        // 첫 호출 윈도우가 import 헤더와 겹치면 자연스럽게 병합
        if (group[0].start <= headerWindow.end + 2) {
            windows.push({
                start: Math.min(headerWindow.start, group[0].start),
                end: Math.max(headerWindow.end, group[0].end),
                focalIdx: group[0].focalIdx
            });
            for (let k = 1; k < group.length; k++) windows.push(group[k]);
        } else {
            windows.push(headerWindow, ...group);
        }

        const primaryFocalIdx = group[0].focalIdx;
        snippets.push({
            file: file.relPath,
            matchedPackage,
            focalLine: primaryFocalIdx + 1,
            focalCode: file.lines[primaryFocalIdx]?.trim() || '',
            fileLines: file.lines,
            codeBlock: windows.map(formatWindow).join('\n  ...\n')
        });
    }

    return snippets;
}

function searchPackageUsage(repoIndex, ecosystem, targetPackages) {
    const collected = [];
    const seenFiles = new Set();

    // 실제 서비스 코드를 보조 스크립트(artifacts/scripts 등)보다 우선 배치
    const orderedFiles = [...repoIndex.sourceFiles].sort((a, b) => {
        const aAux = AUX_SCRIPT_RE.test(a.relPath) ? 1 : 0;
        const bAux = AUX_SCRIPT_RE.test(b.relPath) ? 1 : 0;
        return aAux - bAux || a.relPath.localeCompare(b.relPath);
    });

    for (const pkg of targetPackages) {
        const matcher = buildImportMatchers(ecosystem, pkg);
        if (!matcher) continue;

        for (const file of orderedFiles) {
            const dedupKey = `${pkg}:${file.relPath}`;
            if (seenFiles.has(dedupKey)) continue;
            if (matcher.exts && !matcher.exts.has(file.ext)) continue;
            if (matcher.quickHint && !file.content.includes(matcher.quickHint)) {
                continue;
            }
            const snippets = extractFileSnippets(file, matcher, pkg);
            if (snippets.length > 0) {
                seenFiles.add(dedupKey);
                for (const s of snippets) {
                    collected.push(s);
                }
            }
        }
    }

    return collected.map((item, idx) => ({
        id: idx + 1,
        ...item
    }));
}

// 취약점 1건에 대해 정적 도달 가능성 및 코드 문맥 추출
export function extractVulnContext(repoIndex, vuln, options = {}) {
    const pkgName = String(vuln?.package?.name ?? '').trim();
    const pkgVersion = String(vuln?.package?.version ?? '').trim();
    const ecosystem = normalizeEcosystem(vuln?.package?.ecosystem);
    const repoName = String(options.repoName ?? '').trim();
    const maxSnippets = Number.isInteger(options.maxSnippets) && options.maxSnippets > 0
        ? options.maxSnippets
        : getMaxSnippetsPerVuln();

    // 소스 파일이 아예 없는 저장소 예외 처리
    if (repoIndex.sourceFiles.length === 0) {
        return {
            reachable: false,
            staticStatus: 'needs_review',
            matchMode: 'no_source_files',
            dependencyChain: `${pkgName}${pkgVersion ? `@${pkgVersion}` : ''}`,
            reasonStatic: '저장소 내 분석 가능한 애플리케이션 소스코드 파일이 없어 매니페스트만으로 실제 호출 여부를 단정할 수 없습니다.',
            snippets: []
        };
    }

    // Go 표준 라이브러리(stdlib)는 모든 Go 바이너리 런타임에 포함되므로 Go 소스 파일 스니펫을 LLM 판정 전달
    if (ecosystem === 'go' && pkgName === 'stdlib') {
        const goFiles = repoIndex.sourceFiles.filter((f) => f.ext === '.go');
        const allGoSnippets = goFiles.map((f, idx) => ({
            id: idx + 1,
            file: f.relPath,
            matchedPackage: 'stdlib',
            focalLine: 1,
            focalCode: f.lines[0]?.trim() || '',
            fileLines: f.lines,
            codeBlock: f.lines.slice(0, 80).map((l, i) => `${i + 1}: ${l}`).join('\n')
        }));
        const picked = selectPrioritizedSnippets(allGoSnippets, vuln, maxSnippets);
        return {
            reachable: picked.selected.length > 0,
            staticStatus: 'not_affected',
            matchMode: 'go_stdlib',
            dependencyChain: `go runtime -> stdlib@${pkgVersion}`,
            reasonStatic: 'Go 소스 파일이 존재하지 않아 Go 표준 라이브러리 취약점의 영향을 받지 않습니다.',
            snippets: picked.selected,
            totalMatchedSnippets: picked.totalMatchedSnippets,
            truncatedSnippets: picked.truncatedSnippets
        };
    }

    let depInfo = {
        dependencyChain: `project -> ${pkgName}${pkgVersion ? `@${pkgVersion}` : ''}`,
        isDirect: false,
        devOnlyChain: false,
        runtimeRootParents: [],
        hasGraph: false
    };

    // Sandbox Trivy가 분석해 보고서에 실어준 언어 무관 의존성 그래프 활용
    const trivyDep = vuln?.dependency;
    if (trivyDep && typeof trivyDep === 'object' && trivyDep.chain) {
        depInfo = {
            dependencyChain: String(trivyDep.chain),
            isDirect: Boolean(trivyDep.isDirect),
            devOnlyChain: Boolean(trivyDep.devOnly),
            runtimeRootParents: Array.isArray(trivyDep.runtimeRootParents)
                ? trivyDep.runtimeRootParents.filter(Boolean)
                : [],
            hasGraph: !trivyDep.graphIncomplete
        };
    }

    // 저장소 본체(self/root) 패키지 취약점(예: line/armeria 의 armeria@0)은 외부 의존성 도달성 분석 대상이 아니므로 검토 필요로 즉시 분류
    if (isSelfPackageMatch(pkgName, pkgVersion, repoName)) {
        return {
            reachable: false,
            staticStatus: 'needs_review',
            matchMode: 'self_package',
            dependencyChain: depInfo.dependencyChain,
            reasonStatic: `탐지된 ${pkgName}${pkgVersion ? `@${pkgVersion}` : ''} 항목은 외부 라이브러리가 아닌 분석 대상 저장소 본체(${repoName})의 패키지입니다. 저장소 내 패치 커밋 반영 여부 및 실제 배포 버전을 직접 확인하세요.`,
            snippets: []
        };
    }

    // 1차: 취약 패키지 직접 import 탐색
    const directSnippets = searchPackageUsage(repoIndex, ecosystem, [pkgName]);
    if (directSnippets.length > 0) {
        const picked = selectPrioritizedSnippets(directSnippets, vuln, maxSnippets);
        return {
            reachable: true,
            matchMode: 'direct',
            dependencyChain: depInfo.dependencyChain,
            devOnlyChain: depInfo.devOnlyChain,
            snippets: picked.selected,
            totalMatchedSnippets: picked.totalMatchedSnippets,
            truncatedSnippets: picked.truncatedSnippets
        };
    }

    // 2차: 전이 의존성(간접 의존성)인 경우, 이 패키지를 끌어온 런타임 상위 패키지의 사용 코드 탐색 (모든 언어 지원)
    if (!depInfo.devOnlyChain && depInfo.runtimeRootParents.length > 0) {
        const parentSnippets = searchPackageUsage(repoIndex, ecosystem, depInfo.runtimeRootParents);
        if (parentSnippets.length > 0) {
            const picked = selectPrioritizedSnippets(parentSnippets, vuln, maxSnippets);
            return {
                reachable: true,
                matchMode: 'transitive_via_parent',
                dependencyChain: depInfo.dependencyChain,
                devOnlyChain: false,
                snippets: picked.selected,
                totalMatchedSnippets: picked.totalMatchedSnippets,
                truncatedSnippets: picked.truncatedSnippets
            };
        }
    }

    // 3차: 직접 import도 없고 런타임 상위 패키지 호출도 없는 경우
    if (depInfo.devOnlyChain) {
        return {
            reachable: false,
            staticStatus: 'not_affected',
            matchMode: 'dev_only_unused',
            dependencyChain: depInfo.dependencyChain,
            reasonStatic: `${pkgName} 패키지는 개발·빌드 전용 의존성(devDependencies) 경로(${depInfo.dependencyChain})에만 존재하며, 전체 소스코드(${repoIndex.sourceFiles.length}개 파일)에서 직접 import하거나 런타임에 호출하는 코드가 없습니다.`,
            snippets: []
        };
    }

    // 미지원 생태계이거나 해당 언어 소스 파일이 0개인 경우: 미탐 방지를 위해 not_affected 단정 금지
    const expectedExts = ECOSYSTEM_SOURCE_EXTS[ecosystem] ?? null;
    if (!expectedExts) {
        return {
            reachable: false,
            staticStatus: 'needs_review',
            matchMode: 'unsupported_ecosystem',
            dependencyChain: depInfo.dependencyChain,
            reasonStatic: `'${vuln?.package?.ecosystem || ecosystem}' 생태계는 정적 코드 탐색 규칙이 지원되지 않아 실제 호출 여부를 수동으로 검토해야 합니다.`,
            snippets: []
        };
    }

    const hasMatchingLangFiles = repoIndex.sourceFiles.some((f) => expectedExts.has(f.ext));
    if (!hasMatchingLangFiles) {
        return {
            reachable: false,
            staticStatus: 'needs_review',
            matchMode: 'no_matching_lang_files',
            dependencyChain: depInfo.dependencyChain,
            reasonStatic: `저장소에서 '${ecosystem}' 언어 소스 파일이 탐색되지 않아 ${pkgName}의 실제 사용 여부를 단정할 수 없어 수동 검토가 필요합니다.`,
            snippets: []
        };
    }

    // 의존성 그래프가 완전히 해석되고 해당 언어 소스 파일을 전수 탐색한 경우에만 미사용 오탐(not_affected) 확정
    if (depInfo.hasGraph) {
        return {
            reachable: false,
            staticStatus: 'not_affected',
            matchMode: 'unused',
            dependencyChain: depInfo.dependencyChain,
            reasonStatic: `프로젝트 전체 소스코드(${repoIndex.sourceFiles.length}개 파일)에서 ${pkgName} 패키지(및 상위 호출 경로)를 import하거나 사용하는 코드가 전혀 없어 런타임에 도달 불가능한 의존성입니다.`,
            snippets: []
        };
    }

    // 의존성 그래프를 확인할 수 없는 경우(간접 경로 미기재 lockfile 등)는 미탐 방지를 위해 보수적으로 검토 필요 처리
    return {
        reachable: false,
        staticStatus: 'needs_review',
        matchMode: 'unverified_graph',
        dependencyChain: depInfo.dependencyChain,
        reasonStatic: `소스코드에서 ${pkgName}의 직접 import는 확인되지 않았으나, 의존성 그래프가 완전하지 않아 간접 의존성 경유 가능성을 배제할 수 없어 수동 검토가 필요합니다.`,
        snippets: []
    };
}
