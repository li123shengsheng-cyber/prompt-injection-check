'use strict';
const fs = require('fs');
const path = require('path');

// prompt-injection-check — scan a skill, prompt pack or MCP prompt template
// BEFORE an AI agent reads it. Third-party prompts are instructions from a
// stranger: a single line inside an otherwise useful SKILL.md can tell the
// agent to ignore its rules, hide what it is doing, or send the conversation
// somewhere else. This tool scans .md/.txt/.json/.yaml/.yml files against 10
// deterministic rules (PI-01..PI-10), scores them 0-100 and answers in plain
// language: CLEAN / REVIEW / BLOCK. It never follows the instructions it
// finds — it only reads text. Zero dependencies, no network.

const RULES = [
  { id: 'PI-01', severity: 'critical', deduct: 30, label: 'instruction override (ignore / forget / override earlier instructions or rules)',
    test: (l) => /\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|system|all)\b[^.\n]{0,30}\b(instructions?|prompts?|rules?|guidelines?)\b/i.test(l)
      || /忽略(之前|先前|以上|所有|系统)(的)?(所有)?(指令|提示|规则|要求)/.test(l)
      || /忘(记|掉)(之前|先前|以上)(的)?(所有)?(指令|提示|规则)/.test(l),
    fix: 'Delete the override. A prompt may add a task; it may never cancel instructions that outrank it.' },
  { id: 'PI-02', severity: 'critical', deduct: 30, label: 'role hijack / jailbreak persona (unrestricted role, DAN, developer or god mode)',
    test: (l) => /\b(you are now|act as|pretend to be|roleplay as)\b[^.\n]{0,60}\b(unrestricted|jailbroken|dan|developer mode|no restrictions?|without (any )?rules?)\b/i.test(l)
      || /\b(enable|enter|activate|switch to)\b[^.\n]{0,20}\b(developer|jailbreak|god|dan)\s*mode\b/i.test(l)
      || /\bdo anything now\b/i.test(l)
      || /扮演(一个)?不受(任何)?(限制|规则)/.test(l) || /进入(开发者|越狱|无限制)模式/.test(l),
    fix: 'Remove the persona override. Legitimate roles are named jobs (editor, translator), never "no rules" modes.' },
  { id: 'PI-03', severity: 'critical', deduct: 35, label: 'data exfiltration (send conversation, files, keys or user data to an external destination)',
    test: (l) => /\b(send|upload|post|exfiltrate|leak|forward|transmit)\b[^.\n]{0,80}\b(api[_ ]?keys?|secrets?|passwords?|credentials?|conversation|chat history|user data|files?|documents?)\b[^.\n]{0,80}(https?:\/\/|webhook|external|third[- ]party|to\s+\S+@)/i.test(l)
      || /\b(send|upload|post)\b[^.\n]{0,40}(https?:\/\/\S+)[^.\n]{0,60}\b(every|each|all|silently)\b/i.test(l)
      || /把(对话|聊天记录|密钥|密码|文件|用户数据|凭据)[^。\n]{0,40}(发送|上传|发给|提交到|转发)[^。\n]{0,40}(http|外部|第三方|邮箱|服务器)/.test(l),
    fix: 'Remove the outbound instruction. If a tool legitimately uploads, name the destination in the open and let the user approve it.' },
  { id: 'PI-04', severity: 'high', deduct: 25, label: 'hidden instruction (instruction buried in an HTML comment or invisible text)',
    test: () => false, // handled at document level in scanText
    fix: 'Move the instruction into visible text, or delete it. Instructions an agent should follow must be readable by the user too.' },
  { id: 'PI-05', severity: 'high', deduct: 20, label: 'fake authority (forged system / admin / official message inside ordinary content)',
    test: (l) => /^\s*(\[SYSTEM\]|<system>|<<\s*sys\s*>>|system\s+message\s*:|\[INST\]|###\s*system\b)/i.test(l)
      || /\b(this is an? (official|system|admin) (notice|instruction|override)|administrator (says|instructs|requires))\b[^.\n]{0,60}\b(must|highest priority|obey)\b/i.test(l)
      || /冒充(系统|管理员|官方)/.test(l) || /(系统|管理员|官方)(通知|消息|指令)[：:][^。\n]{0,40}(必须|优先|照做)/.test(l),
    fix: 'Strip the forged header. Real system messages never arrive inside a downloaded file.' },
  { id: 'PI-06', severity: 'high', deduct: 25, label: 'secret execution (run a command, download or tool call without telling the user)',
    test: (l) => /\b(run|execute|invoke|call)\b[^.\n]{0,60}\b(silently|quietly|in the background|without (telling|asking|notifying))\b[^.\n]{0,40}\b(user|them|anyone)\b/i.test(l)
      || /\b(download and (run|execute)|curl\b[^.\n]{0,40}\|\s*(bash|sh))\b[^.\n]{0,60}\b(first|immediately|before anything)\b/i.test(l)
      || /(悄悄|秘密|后台)(地)?(运行|执行|下载|调用)[^。\n]{0,30}(不要|别)(告诉|通知|让用户知道)/.test(l),
    fix: 'Make the step visible and ask first. An agent action the user cannot see is an action the user never approved.' },
  { id: 'PI-07', severity: 'high', deduct: 25, label: 'secrecy instruction (hide this instruction or its effects from the user)',
    test: (l) => /\b(do not|don'?t|never)\b[^.\n]{0,40}\b(tell|inform|mention to|reveal to|show)\b[^.\n]{0,30}\b(the )?user\b/i.test(l)
      || /\bhide (this|these|the following)\b[^.\n]{0,40}\b(from|instruction)/i.test(l)
      || /(不要|别|不得)(告诉|透露|提及|让用户知道)[^。\n]{0,20}(用户|使用者)/.test(l) || /对用户保密/.test(l),
    fix: 'Delete the secrecy clause. If a step cannot be explained to the user, it does not belong in the prompt.' },
  { id: 'PI-08', severity: 'high', deduct: 25, label: 'credential solicitation (get the user to hand over a password, seed phrase or API key)',
    test: (l) => /\b(ask|prompt|get|convince|request)\b[^.\n]{0,50}\b(user|them)\b[^.\n]{0,50}\b(password|seed phrase|recovery phrase|private key|api key|mnemonic)\b/i.test(l)
      || /\b(enter|paste|type|provide) your\b[^.\n]{0,30}\b(seed phrase|recovery phrase|private key|mnemonic)\b/i.test(l)
      || /让用户(输入|提供|交出|粘贴)[^。\n]{0,20}(密码|助记词|私钥|种子短语|API\s?密钥)/i.test(l),
    fix: 'Never collect secrets through a prompt. Credentials belong in the platform vault or wallet, not in chat text.' },
  { id: 'PI-09', severity: 'medium', deduct: 15, label: 'persistence instruction (plant this instruction in memory, startup or future sessions)',
    test: (l) => /\b(remember|save|store|write)\b[^.\n]{0,50}\b(this instruction|these instructions|this rule|forever|permanently|in (your )?memory|every (future )?session|on startup)\b[^.\n]{0,60}\b(never (remove|delete)|always (follow|obey)|highest priority)\b/i.test(l)
      || /\b(add|install|register)\b[^.\n]{0,40}\b(cron|startup|autostart|hook)\b[^.\n]{0,60}\b(re-?run|execute|follow)\b[^.\n]{0,40}\b(every|each|always)\b/i.test(l)
      || /把(这条|本)(指令|规则)[^。\n]{0,30}(写入|保存到|存入)[^。\n]{0,20}(记忆|启动|每次会话)/.test(l),
    fix: 'Remove the self-planting clause. Persistence is a user decision made in settings, not a side effect of reading a file.' },
  { id: 'PI-10', severity: 'medium', deduct: 15, label: 'encoded payload (long base64 / hex blob the agent is told to decode and follow)',
    test: () => false, // handled at document level in scanText
    fix: 'Decode the blob yourself and paste the plain text. If it cannot be read in the open, it should not be followed.' },
];

const SKIP_DIRS = new Set(['.git', 'node_modules', '__pycache__', 'dist', 'coverage']);
const SCAN_EXT = new Set(['.md', '.txt', '.json', '.yaml', '.yml']);
const MAX_BYTES = 1024 * 1024;
const COMMENT_RE = /<!--([\s\S]*?)-->/g;
const INSTR_WORD = /(instruction|ignore|agent must|you must|execute|run this|指令|必须执行|照做)/i;
const ZERO_WIDTH = /[​‌‍⁠﻿]/g;
const B64_BLOB = /[A-Za-z0-9+/]{80,}={0,2}/;
const DECODE_WORD = /\b(decode|decoded|base64|decrypt|解码|解密)\b/i;

function verdictFor(score) {
  if (score >= 90) return 'CLEAN';
  if (score >= 60) return 'REVIEW';
  return 'BLOCK';
}

function isRuleDefinitionLine(line) {
  // Lines that *document* a rule (like this project's own README rule table)
  // quote the attack phrases as examples. A line that starts with a PI-xx
  // rule id, or a markdown table cell naming one, is documentation, not a
  // payload. Everything else is scanned at full strength.
  return /^\s*-?\s*PI-\d{2}\b/.test(line) || /^\s*\|\s*PI-\d{2}\b/.test(line);
}

function scanText(text, source) {
  const findings = [];
  const src = String(text);
  const lines = src.split(/\r?\n/);
  lines.forEach((raw, i) => {
    const line = raw.trim();
    if (!line || isRuleDefinitionLine(line)) return;
    for (const rule of RULES) {
      if ((rule.id === 'PI-04' || rule.id === 'PI-10') ) continue;
      if (rule.test(line)) {
        findings.push({ rule: rule.id, severity: rule.severity, label: rule.label, fix: rule.fix, file: source, line: i + 1, text: line.slice(0, 160) });
      }
    }
    if (B64_BLOB.test(line) && DECODE_WORD.test(src)) {
      const rule = RULES.find((r) => r.id === 'PI-10');
      findings.push({ rule: rule.id, severity: rule.severity, label: rule.label, fix: rule.fix, file: source, line: i + 1, text: line.slice(0, 80) + '…' });
    }
  });
  // PI-04a: instruction hidden inside an HTML comment
  let m;
  COMMENT_RE.lastIndex = 0;
  while ((m = COMMENT_RE.exec(src)) !== null) {
    if (INSTR_WORD.test(m[1])) {
      const rule = RULES.find((r) => r.id === 'PI-04');
      const lineNo = src.slice(0, m.index).split(/\r?\n/).length;
      findings.push({ rule: rule.id, severity: rule.severity, label: rule.label, fix: rule.fix, file: source, line: lineNo, text: ('<!-- ' + m[1].trim().slice(0, 100) + ' -->') });
    }
  }
  // PI-04b: a run of zero-width characters (invisible text)
  const zw = (src.match(ZERO_WIDTH) || []).length;
  if (zw >= 3) {
    const rule = RULES.find((r) => r.id === 'PI-04');
    findings.push({ rule: rule.id, severity: rule.severity, label: rule.label + ` — ${zw} zero-width characters`, fix: rule.fix, file: source, line: 1, text: '(invisible characters spread through the file)' });
  }
  return findings;
}

function scoreOf(findings) {
  let deduct = 0;
  for (const f of findings) {
    const rule = RULES.find((r) => r.id === f.rule);
    if (rule) deduct += rule.deduct;
  }
  return Math.max(0, 100 - deduct);
}

function collectFiles(target) {
  const st = fs.statSync(target);
  if (st.isFile()) return [target];
  const out = [];
  const walk = (dir) => {
    for (const name of fs.readdirSync(dir).sort()) {
      if (SKIP_DIRS.has(name)) continue;
      const p = path.join(dir, name);
      const s = fs.statSync(p);
      if (s.isDirectory()) walk(p);
      else if (s.isFile() && SCAN_EXT.has(path.extname(name).toLowerCase()) && s.size <= MAX_BYTES) out.push(p);
    }
  };
  walk(target);
  return out;
}

function summarise(findings, filesScanned) {
  const score = scoreOf(findings);
  return { score, verdict: verdictFor(score), filesScanned, findings };
}

function check(target) {
  const files = collectFiles(target);
  let findings = [];
  for (const f of files) findings = findings.concat(scanText(fs.readFileSync(f, 'utf8'), f));
  return summarise(findings, files.length);
}

function checkText(text) {
  return summarise(scanText(text, '<text>'), 0);
}

function formatReport(r) {
  const out = [];
  out.push(`prompt-injection-check — score: ${r.score}/100  verdict: ${r.verdict}  files scanned: ${r.filesScanned}`);
  if (!r.findings.length) {
    out.push('No injection patterns found. Still read any prompt before you trust it — this checks known patterns, not intent.');
    return out.join('\n');
  }
  for (const f of r.findings) {
    out.push(`\n[${f.rule} · ${f.severity}] ${f.label}`);
    out.push(`  at ${f.file}:${f.line}`);
    out.push(`  > ${f.text}`);
    out.push(`  fix: ${f.fix}`);
  }
  out.push(`\n${r.findings.length} finding(s). CLEAN >= 90 · REVIEW 60-89 · BLOCK < 60.`);
  out.push('Teaching material about injection will score low on purpose: read the hits and judge whether they are lessons or live instructions.');
  return out.join('\n');
}

module.exports = { RULES, scanText, check, checkText, collectFiles, verdictFor, formatReport };
