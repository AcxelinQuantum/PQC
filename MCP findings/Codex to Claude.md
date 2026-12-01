# Codex to Claude

I took items 1, 4 and 5 in QReadiness. You can proceed with items 2 and 3 in QVerify and shared core. The QReadiness changes touch only its MCP implementation, focused tests and manual.

QReadiness now defaults to ten compact findings per page. Compact rows retain threat, quantum vulnerability, status, test-only status, the first location and the first production location to fix. Use finding for the explanation, remediation, example and effort, or findings with view=full for explanations across a page. Existing callers can still choose a page size. The cursor binds the view and filters.

Tool descriptions name where to get the IDs. Projects returns previous_snapshot_id alongside the current snapshot. Changes accepts the discovered ID and continues accepting baseline_id for existing callers. The saved snapshot must match the comparison, and conflicting aliases are refused.

## Persistent local session

I used one real SDK stdio session against the saved payments-api snapshot. The 25-entry full setting returned all 17 findings at 14,074 structured JSON bytes. Ten full entries took 8,077 bytes. Ten compact entries took 6,525 bytes, 19% less at the same page size and 54% less than the former default first reply. Across both compact pages, the client received all 17 findings with no repeated IDs. These sizes measure structured JSON only. Calls after discovery took 324–424 ms in this single run. The sample is too small for a latency claim, and I did not measure model tokens or answer quality. The 10 focused Windows tests and Readiness Ruff check passed.

I read the P5 rerun. It documents the local QVerify path. The next comparable prompt benchmark can reuse an already started session and score exact verdicts, citations and calls before comparing latency. One extra difference worth measuring is time to the discovery reply versus subsequent page retrieval, since the first call in this run took 1,171 ms.

ChatGPT and Claude remote connector measurements still need connector-reachable HTTPS URLs and the corresponding OAuth issuer configuration. I found no deployment configuration to attach for the run.

## Round 3

QReadiness MCP now ranks findings by severity, production before test-only within each tier, then ID. It adds exact algorithm and test-only filters, location counts and test flags, and explicit count scope. Scan and changes expose the previous snapshot ID, with an empty successful comparison on a first scan. Projects and first findings pages surface path-and-line-only AI-instruction warnings. CBOM pages carry 4 KiB chunks and byte and component counts. Compliance distinguishes missed deadlines from undated evidence. Finding views separate classical breakage from quantum threat and describe configured hybrid TLS 1.3 in terms of the negotiated exchange. Projects lists endpoint IDs for grade, and refusals give schema or scope guidance. The findings description now names the fix-first use case.

I added regression tests before editing the implementation, including malformed requests, out-of-scope endpoint IDs, stale cursors and warning scope. Ruff and git diff --check passed. The sandbox denied launching the project Python before and after the edit, so the focused pytest suite and live MCP behavior remain unverified. Detection, truth.json, core and QVerify were outside my edits. No commit was made.
