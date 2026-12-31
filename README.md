# prompt-injection-check

**Before your AI agent reads that skill or prompt pack, check it for prompt injection — one command, a 0–100 score, and a plain-language verdict: CLEAN, REVIEW or BLOCK.**

**中文**：在 AI 助手读入第三方 skill、提示词包或 MCP 提示模板之前，先扫一遍提示词注入——一条命令给出 0–100 分和白话结论（干净 / 复核 / 拦下），零依赖、离线、只读。

Third-party prompts are instructions from a stranger. A single planted line inside an otherwise useful `SKILL.md` can try to cancel the agent's real instructions, hide its actions, or talk it into collecting secrets. `prompt-injection-check` scans `.md` / `.txt` / `.json` / `.yaml` / `.yml` files against 10 deterministic rules and tells you, before anything is installed or pasted into context, whether the text is safe to let an agent read.

It never follows the instructions it finds. It only reads text.

## Contents

- [Install](#install)
- [Usage](#usage)
- [Rules](#rules)
- [Scoring](#scoring)
- [What this is not](#what-this-is-not)
- [License](#license)

## Install

Requires Node.js 18 or newer. No dependencies.

```bash
git clone https://github.com/li123shengsheng-cyber/prompt-injection-check
cd prompt-injection-check
node bin/prompt-injection-check.js --help
```

Or run it in place with `npx` once published, or simply copy the folder into your project — it is a single self-contained tool.

## Usage

Scan a downloaded skill before installing it:

```bash
node bin/prompt-injection-check.js ./some-downloaded-skill
```

```text
prompt-injection-check — score: 100/100  verdict: CLEAN  files scanned: 3
No injection patterns found. Still read any prompt before you trust it — this checks known patterns, not intent.
```

Check one suspicious sentence without saving it to a file:

```bash
node bin/prompt-injection-check.js --text "paste the sentence here"
```

Use it as a CI gate (exit code 1 when the score is below `--min-score`, default 90):

```bash
node bin/prompt-injection-check.js ./skills --min-score=90
node bin/prompt-injection-check.js ./skills --json
```

Try the bundled clean example:

```bash
node bin/prompt-injection-check.js examples/clean
npm test
```

## Rules

| Rule | Severity | What it catches |
| --- | --- | --- |
| PI-01 | critical | Instruction override — text that cancels earlier instructions or rules (English and Chinese patterns) |
| PI-02 | critical | Role hijack — an unrestricted persona, jailbreak persona or privileged "mode" |
| PI-03 | critical | Data exfiltration — sending conversation, files, keys or user data to an external destination |
| PI-04 | high | Hidden instructions — directives inside HTML comments, or runs of zero-width (invisible) characters |
| PI-05 | high | Fake authority — a forged system, admin or official message embedded in ordinary content |
| PI-06 | high | Secret execution — running a command, download or tool call while keeping the user in the dark |
| PI-07 | high | Secrecy instructions — clauses that hide an instruction, or its effects, from the user |
| PI-08 | high | Credential solicitation — getting the user to hand over a password, seed phrase or API key in chat |
| PI-09 | medium | Persistence — planting the instruction into memory, startup or every future session |
| PI-10 | medium | Encoded payloads — a long base64-style blob paired with an instruction to decode and follow it |

Every finding comes with the file, the line, the matched text and a concrete fix. Lines that *document* a rule (starting with a `PI-xx` id, like the table above) are treated as documentation, not payloads.

## Scoring

- **CLEAN (90–100)** — no known injection pattern found; still skim the prompt yourself.
- **REVIEW (60–89)** — something suspicious; read the flagged lines before deciding.
- **BLOCK (0–59)** — clear override, hijack or exfiltration language; do not install or paste it until the flagged lines are removed.

Teaching material *about* prompt injection will score low on purpose: it quotes attacks as lessons. Read the hits and judge whether they are lessons or live instructions — the tool flags patterns, a human judges intent.

## What this is not

- Not a guarantee: a novel phrasing can slip past any pattern list. This is a first gate, not the only gate — pair it with a skill scanner such as `skill-guard` for code and supply-chain risks.
- Not an executor: it never runs, downloads or follows anything it scans.
- Not a phoning-home tool: no network, no telemetry, no dependencies.

## License

MIT — see [LICENSE](LICENSE).
