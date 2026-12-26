// Расчёты для отчёта: npm run experiment
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { experiment } from '../js/birthday.js';
import { analyze } from '../js/analyzer.js';

const hash = s => createHash('sha256').update(s).digest().readUInt32BE(0);
const birthday = [];
for (const bits of [12, 16, 20]) birthday.push(await experiment(bits, 1000, hash));
const model = [false, true].map(fixed => {
  const r = analyze(fixed);
  return { protocol: fixed ? 'NSL' : 'NSPK', states: r.states, attackSteps: r.attack?.length ?? 0 };
});
writeFileSync(new URL('../results.json', import.meta.url), JSON.stringify({ birthday, model }, null, 2));
console.log(birthday.map(({ bins, ...r }) => r), model);
