// Fastest Log Secret Redactor: mask API keys, emails and card numbers, in that exact order.
// Keys and cards use the brief's regexes directly. The email regex backtracks badly on long
// alphanumeric runs (it was ~90% of the runtime on the practice log), so the email pass is a
// hand scanner that reproduces /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g exactly:
// leftmost match, local part = the maximal run of local chars before '@' (never reaching back
// before the resume point after a previous match), domain = the maximal run of domain chars
// after '@', split at the rightmost dot that has at least two letters after it (the greedy
// domain part backtracking), match ending after the maximal letter run. A failed '@' just
// moves the search on. Working in latin1 keeps every byte 1:1 (input is UTF-8, every pattern
// character is ASCII, non-ASCII bytes are never inside a match), so untouched bytes round-trip.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const KEYS = /(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const CARDS = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

// char-class tables for the email scanner
const LOCAL = new Uint8Array(256);
const DOMAIN = new Uint8Array(256);
const LETTER = new Uint8Array(256);
for (let c = 48; c <= 57; c++) LOCAL[c] = DOMAIN[c] = 1; // 0-9
for (let c = 65; c <= 90; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; // A-Z
for (let c = 97; c <= 122; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; // a-z
for (const ch of '._%+-') LOCAL[ch.charCodeAt(0)] = 1;
for (const ch of '.-') DOMAIN[ch.charCodeAt(0)] = 1;

function maskEmails(s: string): string {
  let at = s.indexOf('@');
  if (at < 0) return s;
  const parts: string[] = [];
  let copied = 0; // s[0..copied) already emitted
  let resume = 0; // regex search position; a match's local part may not start before it
  while (at >= 0) {
    // local part: maximal run of LOCAL chars ending at at-1, bounded below by resume
    let start = at;
    while (start > resume && LOCAL[s.charCodeAt(start - 1)]) start--;
    let end = -1;
    if (start < at) {
      // domain run: maximal DOMAIN chars after '@'
      let runEnd = at + 1;
      while (runEnd < s.length && DOMAIN[s.charCodeAt(runEnd)]) runEnd++;
      // rightmost dot at position > at+1 (domain part needs >= 1 char) with >= 2 letters after
      for (let dot = runEnd - 1; dot > at + 1; dot--) {
        if (s.charCodeAt(dot) !== 46) continue; // '.'
        let letters = 0;
        while (dot + 1 + letters < runEnd && LETTER[s.charCodeAt(dot + 1 + letters)]) letters++;
        if (letters >= 2) {
          end = dot + 1 + letters;
          break;
        }
      }
    }
    if (end > 0) {
      parts.push(s.slice(copied, start), '[EMAIL]');
      copied = end;
      resume = end;
      at = s.indexOf('@', end);
    } else {
      at = s.indexOf('@', at + 1);
    }
  }
  if (parts.length === 0) return s;
  parts.push(s.slice(copied));
  return parts.join('');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir).find((f) => f.endsWith('.in'));
if (name) {
  let text = readFileSync(inDir + '/' + name, 'latin1');
  if (text.includes('k_')) text = text.replace(KEYS, '[KEY]');
  text = maskEmails(text);
  if (/\d{4}/.test(text)) text = text.replace(CARDS, '[CARD]');
  writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', text, 'latin1');
}
