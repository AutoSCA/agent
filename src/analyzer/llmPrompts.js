export const MAX_LINE_CHARS = 220;
export const MAX_OLLAMA_SNIPPET_CHARS = 2200;
export const MAX_OLLAMA_BATCH_CHARS = 6500;
export const MAX_GEMINI_SNIPPET_CHARS = 3600;
export const MAX_GEMINI_BATCH_CHARS = 60000;

export const SYSTEM_PROMPT_EN = [
    'You are a software supply-chain security (SCA) and source-code reachability expert.',
    'Compare the vulnerability trigger conditions in [Advisory] (vulnerable function, option, or input path) against the actual project code in [Source Snippets], and judge real-world impact strictly.',
    '',
    '[Classification Criteria]',
    '1. "affected": The vulnerable function, feature, or option path is actually called in the code, or enabled by default through an imported parent package where external/untrusted input can reach it.',
    '2. "not_affected": The package is connected, but the specific vulnerable function, option, or feature is never used, or is only called with demonstrably safe fixed configuration.',
    '3. "needs_review": Reachability or exploitability cannot be ruled out with 100% certainty from the provided snippets alone (e.g., indirect dependency internals or dynamic arguments).',
    '',
    '[Output Rules]',
    '- status: "affected" if ANY snippet is affected; otherwise "needs_review" if ANY snippet requires review; otherwise "not_affected".',
    '- evidence_lines: Include EVERY snippet location that is "affected" or "needs_review" with its exact snippet_id, line number, and per-location status ("affected" or "needs_review"). Exclude safe ("not_affected") snippets.',
    '- summary: Write 1-2 concise sentences strictly in Korean (한국어), citing concrete file names, line numbers, and the called or unused functionality.',
    '- action: If status is "affected" or "needs_review", write 1 concrete remediation sentence strictly in Korean (한국어) (e.g., patch version upgrade or code-level mitigation). If status is "not_affected", return an empty string "".'
].join('\n');

export function trimAdvisoryText(vuln, maxDescChars = 1400) {
    const parts = [];
    if (vuln?.title) parts.push(`Title: ${vuln.title}`);
    if (vuln?.description) {
        const clean = String(vuln.description)
            .replace(/\r\n/g, '\n')
            .replace(/\n{3,}/g, '\n\n')
            .trim();
        parts.push(`Description:\n${clean.length > maxDescChars ? `${clean.slice(0, maxDescChars)}...` : clean}`);
    }
    if (Array.isArray(vuln?.cwes) && vuln.cwes.length > 0) {
        parts.push(`CWEs: ${vuln.cwes.join(', ')}`);
    }
    return parts.join('\n') || 'No detailed advisory description provided.';
}

export function sanitizeCodeBlock(codeBlock, maxChars = MAX_OLLAMA_SNIPPET_CHARS) {
    const lines = String(codeBlock ?? '')
        .split('\n')
        .map((line) => (line.length > MAX_LINE_CHARS ? `${line.slice(0, MAX_LINE_CHARS)}...` : line));
    const joined = lines.join('\n');
    if (joined.length <= maxChars) return joined;
    return `${joined.slice(0, maxChars)}\n  ... (truncated)`;
}

export function buildUserPrompt(vuln, context, chunkSnippets, batchIdx, totalBatches, maxDescChars = 1400) {
    const pkgName = vuln?.package?.name ?? 'unknown';
    const pkgVersion = vuln?.package?.version ?? '';
    const fixedStr = Array.isArray(vuln?.fixedVersions) && vuln.fixedVersions.length > 0
        ? vuln.fixedVersions.join(', ')
        : 'none';

    const matchDesc = context.matchMode === 'direct'
        ? `directly imported '${pkgName}' in project source code`
        : `indirectly reachable via imported parent package (${context.dependencyChain})`;

    const snippetText = chunkSnippets
        .map((s) => `[Snippet #${s.id}] File: ${s.file} (Matched package: ${s.matchedPackage}, Focal line: ${s.focalLine})\n${s.codeBlock}`)
        .join('\n\n');

    const batchLabel = totalBatches > 1
        ? ` (batch ${batchIdx + 1}/${totalBatches}, ${chunkSnippets.length} snippets)`
        : ` (${chunkSnippets.length} snippets)`;

    return [
        `[Vulnerability] ${vuln.id} (Severity: ${vuln.severity}, CVSS: ${vuln.cvssScore ?? 'N/A'})`,
        `[Package] ${pkgName}@${pkgVersion} (${vuln.package?.ecosystem ?? 'unknown'}) | Fixed versions: ${fixedStr}`,
        `[Dependency Chain] ${context.dependencyChain} (${matchDesc})`,
        `[Advisory]\n${trimAdvisoryText(vuln, maxDescChars)}`,
        `[Source Snippets${batchLabel}]\n${snippetText}`
    ].join('\n\n');
}

// LLM이 선택한 snippet_id 및 line 번호를 실제 디스크 원본 코드와 대조하여 환각(Hallucination) 원천 차단
export function resolveVerifiedEvidence(rawEvidenceLines, chunkSnippets, batchStatus) {
    const snippetById = new Map(chunkSnippets.map((s) => [s.id, s]));
    const verifiedMap = new Map();

    if (Array.isArray(rawEvidenceLines)) {
        for (const item of rawEvidenceLines) {
            const snippet = snippetById.get(Number(item?.snippet_id));
            if (!snippet) continue;

            const requestedLine = Number(item?.line);
            const isValidLine =
                Number.isInteger(requestedLine) &&
                requestedLine >= 1 &&
                requestedLine <= snippet.fileLines.length &&
                snippet.fileLines[requestedLine - 1].trim().length > 0;

            const finalLine = isValidLine ? requestedLine : snippet.focalLine;
            const finalCode = snippet.fileLines[finalLine - 1]?.trim() || snippet.focalCode;
            if (!finalCode) continue;

            const itemStatus =
                item?.status === 'affected' || item?.status === 'needs_review'
                    ? item.status
                    : batchStatus === 'affected'
                        ? 'affected'
                        : 'needs_review';

            const key = `${snippet.file}:${finalLine}`;
            const existing = verifiedMap.get(key);
            if (!existing || (existing.status === 'needs_review' && itemStatus === 'affected')) {
                verifiedMap.set(key, {
                    file: snippet.file,
                    line: finalLine,
                    code: finalCode,
                    status: itemStatus
                });
            }
        }
    }

    // affected 또는 needs_review 인데 LLM이 근거 번호를 비웠다면 배치 1번 스니펫의 대표 호출 라인을 자동 연결
    if (verifiedMap.size === 0 && batchStatus !== 'not_affected' && chunkSnippets.length > 0) {
        const primary = chunkSnippets[0];
        verifiedMap.set(`${primary.file}:${primary.focalLine}`, {
            file: primary.file,
            line: primary.focalLine,
            code: primary.focalCode,
            status: batchStatus === 'affected' ? 'affected' : 'needs_review'
        });
    }

    return [...verifiedMap.values()];
}

// 다중 배치 결과를 하나의 impact 객체로 통합 (미검사 스니펫 안전 가드 포함)
export function synthesizeBatchImpact(vuln, context, allSnippets, batchResults, chunkCount) {
    const pkgName = vuln?.package?.name ?? 'unknown';
    const mergedEvidenceMap = new Map();

    for (const res of batchResults) {
        for (const ev of res.evidence ?? []) {
            const key = `${ev.file}:${ev.line}`;
            const existing = mergedEvidenceMap.get(key);
            if (!existing || (existing.status === 'needs_review' && ev.status === 'affected')) {
                mergedEvidenceMap.set(key, ev);
            }
        }
    }

    const evidence = [...mergedEvidenceMap.values()].sort((a, b) => {
        const rank = (s) => (s === 'affected' ? 0 : 1);
        return rank(a.status) - rank(b.status) || a.file.localeCompare(b.file) || a.line - b.line;
    });

    const affectedCount = evidence.filter((e) => e.status === 'affected').length;
    const needsReviewCount = evidence.filter((e) => e.status === 'needs_review').length;

    const hasAffectedBatch = batchResults.some((r) => r.status === 'affected');
    const hasReviewBatch = batchResults.some((r) => r.status === 'needs_review');
    const truncatedSnippets = Number(context.truncatedSnippets ?? 0);
    const totalMatchedSnippets = Number(context.totalMatchedSnippets ?? allSnippets.length);

    let finalStatus = affectedCount > 0 || hasAffectedBatch
        ? 'affected'
        : needsReviewCount > 0 || hasReviewBatch
            ? 'needs_review'
            : 'not_affected';

    // 안전장치: 스니펫 상한으로 미검사 파일이 남아 있는데 앞선 상위 스니펫에서 영향이 확인되지 않은 경우,
    // not_affected로 단정하지 않고 needs_review로 보수 전환해 미탐을 방지
    const upgradedByTruncation = finalStatus === 'not_affected' && truncatedSnippets > 0;
    if (upgradedByTruncation) {
        finalStatus = 'needs_review';
    }

    let summary = '';
    if (upgradedByTruncation) {
        summary = `전체 ${totalMatchedSnippets}개 스니펫 중 CVE 관련도 상위 ${allSnippets.length}개를 우선 검사한 결과 영향이 확인되지 않았으나, 미검사 스니펫 ${truncatedSnippets}개가 남아 수동 검토가 필요합니다.`;
    } else if (batchResults.length === 1) {
        summary = batchResults[0]?.summary || '';
        if (truncatedSnippets > 0 && summary) {
            summary = `${summary} (전체 ${totalMatchedSnippets}개 중 상위 ${allSnippets.length}개 우선 검사)`;
        }
    } else if (finalStatus === 'not_affected') {
        const firstNote = batchResults.find((r) => r.summary)?.summary || '';
        summary = `총 ${allSnippets.length}개 스니펫(${chunkCount}개 배치)을 전수 검사한 결과 취약점의 영향을 받지 않는 것으로 확인되었습니다.${firstNote ? ` ${firstNote}` : ''}`;
    } else {
        const findingSummaries = [];
        const seenSummary = new Set();
        for (const r of batchResults) {
            if (r.status === 'not_affected' || !r.summary) continue;
            if (!seenSummary.has(r.summary)) {
                seenSummary.add(r.summary);
                findingSummaries.push(r.summary);
            }
        }
        const locPreview = evidence
            .slice(0, 6)
            .map((e) => `${e.file}:${e.line}`)
            .join(', ');
        const moreSuffix = evidence.length > 6 ? ` 외 ${evidence.length - 6}곳` : '';
        const scopeLabel = truncatedSnippets > 0
            ? `전체 ${totalMatchedSnippets}개 중 상위 ${allSnippets.length}개 스니펫 우선 검사 결과`
            : `전체 ${allSnippets.length}개 스니펫 검사 결과`;
        const header = `${scopeLabel} 영향 있음 ${affectedCount}곳, 검토 필요 ${needsReviewCount}곳(${locPreview}${moreSuffix})이 확인되었습니다.`;
        const detail = findingSummaries.slice(0, 3).join(' ');
        summary = detail ? `${header} ${detail}` : header;
    }

    if (!summary) {
        summary = '코드 스니펫과 취약점 발현 조건을 대조했으나 추가 검토가 필요합니다.';
    }

    let action = null;
    if (finalStatus !== 'not_affected') {
        const preferredAction =
            batchResults.find((r) => r.status === 'affected' && r.action)?.action ||
            batchResults.find((r) => r.status === 'needs_review' && r.action)?.action ||
            '';
        action = preferredAction || (
            Array.isArray(vuln?.fixedVersions) && vuln.fixedVersions.length > 0
                ? `${pkgName} 패키지를 패치 버전(${vuln.fixedVersions[0]} 이상)으로 업데이트하세요.`
                : `${pkgName} 패키지의 최신 보안 패치 여부를 확인하고 외부 입력 검증을 강화하세요.`
        );
    }

    return {
        status: finalStatus,
        method: 'llm',
        affectedCount,
        needsReviewCount,
        dependencyChain: context.dependencyChain,
        summary,
        evidence,
        action
    };
}
