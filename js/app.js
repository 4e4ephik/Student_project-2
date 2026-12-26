// Интерфейс: выбор сценария, пошаговая диаграмма последовательности, эксперимент
import { SCENARIOS } from './scenarios.js';
import { experiment } from './birthday.js';

const $ = id => document.getElementById(id);
const X = { A: 110, E: 460, B: 810 }, WHO = { A: 'Алиса', E: 'Ева', B: 'Боб' };
let current = SCENARIOS[0], fixed = false, result, shown = 0, request = 0;

function el(parent, name, attrs, content) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', name);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (content !== undefined) node.textContent = content;
  return parent.appendChild(node);
}

function draw() {
  const svg = $('wire'), height = 70 + result.steps.length * 58;
  svg.replaceChildren();
  svg.setAttribute('viewBox', `0 0 920 ${height}`);
  el(svg, 'rect', { x: X.E - 70, y: 0, width: 140, height, fill: 'var(--eve)' });
  for (const k of Object.keys(X)) {
    el(svg, 'text', { x: X[k], y: 22, 'text-anchor': 'middle', class: 'who' }, WHO[k]);
    el(svg, 'line', { x1: X[k], y1: 32, x2: X[k], y2: height, stroke: 'var(--line)', 'stroke-width': 2 });
  }
  result.steps.slice(0, shown).forEach((s, i) => {
    const y = 90 + i * 58, x1 = X[s.from], x2 = X[s.to], cls = s.bad ? 'bad' : '';
    const stroke = s.bad ? 'var(--bad)' : 'var(--ink)';
    if (x1 === x2) el(svg, 'circle', { cx: x1, cy: y, r: 7, fill: stroke });
    else {
      const d = Math.sign(x2 - x1);
      el(svg, 'line', { x1, y1: y, x2, y2: y, stroke, 'stroke-width': 2 });
      el(svg, 'path', { d: `M${x2},${y} l${-12 * d},-6 v12 z`, fill: stroke });
    }
    const mid = Math.min(820, Math.max(100, (x1 + x2) / 2));
    const anchor = x1 !== x2 ? 'middle' : x1 < 200 ? 'start' : x1 > 700 ? 'end' : 'middle';
    el(svg, 'text', { x: x1 === x2 ? x1 : mid, y: y - 12, 'text-anchor': anchor, class: cls }, `${i + 1}. ${s.label}`);
  });
  const done = shown === result.steps.length;
  $('note').textContent = shown ? result.steps[shown - 1].note : 'Нажмите «Следующий шаг».';
  $('verdict').textContent = done ? result.verdict : '';
  $('verdict').className = result.broken ? 'broken' : 'safe';
  $('eve').replaceChildren(...result.steps.slice(0, shown).filter(s => s.learns)
    .map(s => Object.assign(document.createElement('li'), { textContent: s.learns })));
  $('prev').disabled = shown === 0;
  $('next').disabled = $('all').disabled = done;
}

async function load() {
  const mine = ++request;
  $('stage').hidden = false; $('lab').hidden = true;
  $('weak').textContent = 'Уязвимо: ' + current.weak.toLowerCase();
  $('fix').textContent = 'Защита: ' + current.fix;
  $('weak').setAttribute('aria-pressed', !fixed);
  $('fix').setAttribute('aria-pressed', fixed);
  try {
    const next = await current.run(fixed);
    if (mine !== request) return;      // пользователь уже выбрал другое
    result = next; shown = 0; draw();
  } catch (e) {
    $('note').textContent = 'Не удалось выполнить сценарий (нужен https или localhost): ' + e.message;
  }
}

function tabs(active) {
  const items = [...SCENARIOS, { id: 'lab', title: 'Эксперимент с коллизиями' }];
  $('tabs').replaceChildren(...items.map(s => {
    const b = Object.assign(document.createElement('button'), { textContent: s.title });
    b.dataset.id = s.id;
    b.setAttribute('aria-current', s.id === active);
    b.onclick = () => {
      tabs(s.id);
      if (s.id === 'lab') { request++; $('stage').hidden = true; $('lab').hidden = false; }
      else { current = s; fixed = false; load(); }
    };
    return b;
  }));
}

const sha32 = async s => new DataView(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))).getUint32(0);

$('runLab').onclick = async () => {
  $('runLab').disabled = true;
  $('labOut').textContent = 'Считаю…';
  const r = await experiment(Number($('bits').value), 200, sha32, String(Date.now()));
  $('labOut').textContent = `Среднее число хешей: ${r.mean.toFixed(1)}; теория: ${r.theory.toFixed(1)}. ` +
    `χ² = ${r.chi2.toFixed(2)} при критическом значении ${r.critical}: ` +
    (r.chi2 < r.critical ? 'гипотеза не отвергается.' : 'гипотеза отвергается на уровне 0,05.');
  const svg = $('hist'), max = Math.max(...r.bins);
  svg.replaceChildren();
  svg.setAttribute('viewBox', '0 0 920 240');
  r.bins.forEach((v, i) => {
    const h = 190 * v / max;
    el(svg, 'rect', { x: 20 + i * 88, y: 210 - h, width: 76, height: h, fill: 'var(--ink)' });
    el(svg, 'text', { x: 58 + i * 88, y: 205 - h, 'text-anchor': 'middle' }, v);
    el(svg, 'text', { x: 58 + i * 88, y: 230, 'text-anchor': 'middle' }, i + 1);
  });
  $('runLab').disabled = false;
};
$('next').onclick = () => { shown++; draw(); };
$('prev').onclick = () => { shown--; draw(); };
$('all').onclick = () => { shown = result.steps.length; draw(); };
$('weak').onclick = () => { fixed = false; load(); };
$('fix').onclick = () => { fixed = true; load(); };
tabs(current.id);
load();
