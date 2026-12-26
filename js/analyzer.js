// Ограниченный перебор в модели нарушителя Долева–Яо для протокола Нидхема–Шредера.
// Ева управляет сетью: перехватывает, пересылает и собирает сообщения из известных ей значений,
// но не может вскрыть шифр без закрытого ключа.

export const NAMES = { A: 'Алиса', B: 'Боб', E: 'Ева' };
const enc = (key, body) => ({ key, body });
export const show = m => `{${m.body.join(', ')}}pk(${m.key})`;
const id = m => show(m);

// Все значения, известные Еве: имена, её nonce и то, что она смогла расшифровать
function atoms(state) {
  const known = new Set(['A', 'B', 'E', 'Ne']);
  for (const m of state.net) if (m.key === 'E') m.body.forEach(x => known.add(x));
  return [...known];
}

// Сообщения под ключом `key`, которые Ева может доставить: перехваченные или собранные ею
function deliverable(state, key, length) {
  let tuples = [[]];
  for (let i = 0; i < length; i++) tuples = tuples.flatMap(t => atoms(state).map(a => [...t, a]));
  const own = new Map(tuples.map(b => [id(enc(key, b)), { msg: enc(key, b), replay: false }]));
  for (const m of state.net)
    if (m.key === key && m.body.length === length) own.set(id(m), { msg: m, replay: true });
  return [...own.values()];
}

const isNonce = x => x.startsWith('N');
const isName = x => x in NAMES;

// Переходы из состояния; fixed = исправление Лоу (имя отвечающего во 2-м сообщении)
function* moves(s, fixed) {
  const step = (change, ...events) => ({
    ...s, ...change,
    net: [...s.net, ...events.filter(e => e.out).map(e => e.msg)],
    trace: [...s.trace, ...events]
  });
  if (s.a === 0) for (const peer of ['E', 'B']) {
    const msg = enc(peer, ['Na', 'A']);
    yield step({ a: 1, peer }, { from: 'A', to: 'E', msg, out: true,
      note: `Алиса начинает сеанс: собеседник ${NAMES[peer]}` });
  }
  if (s.b === 0) for (const { msg, replay } of deliverable(s, 'B', 2)) {
    const [nonce, claim] = msg.body;
    if (!isNonce(nonce) || !isName(claim) || claim === 'B') continue;
    const reply = enc(claim, fixed ? [nonce, 'Nb', 'B'] : [nonce, 'Nb']);
    yield step({ b: 1, claim },
      { from: 'E', to: 'B', msg, note: `${replay ? 'Ева пересылает' : 'Ева составляет'} сообщение от имени: ${NAMES[claim]}` },
      { from: 'B', to: 'E', msg: reply, out: true, note: 'Боб отвечает своим nonce Nb' });
  }
  if (s.a === 1) for (const { msg, replay } of deliverable(s, 'A', fixed ? 3 : 2)) {
    const [n1, n2, who] = msg.body;
    if (n1 !== 'Na' || !isNonce(n2) || n2 === 'Na' || (fixed && who !== s.peer)) continue;
    const reply = enc(s.peer, [n2]);
    yield step({ a: 2 },
      { from: 'E', to: 'A', msg, note: replay ? 'Ева пересылает ответ, не читая его' : 'Ева составляет ответ' },
      { from: 'A', to: 'E', msg: reply, out: true, note: `Алиса расшифровывает и возвращает ${n2}` });
  }
  if (s.b === 1) for (const { msg } of deliverable(s, 'B', 1)) {
    if (msg.body[0] !== 'Nb') continue;
    yield step({ b: 2 }, { from: 'E', to: 'B', msg, note: 'Ева подтверждает Nb, Боб принимает сеанс' });
  }
}

// Поиск в ширину: первый найденный след атаки кратчайший
export function analyze(fixed = false) {
  const start = { a: 0, peer: null, b: 0, claim: null, net: [], trace: [] };
  const queue = [start], seen = new Set();
  let states = 0;
  while (queue.length) {
    const s = queue.shift();
    const key = [s.a, s.peer, s.b, s.claim, ...s.net.map(id).sort()].join('|');
    if (seen.has(key)) continue;
    seen.add(key);
    states++;
    // Нарушение аутентификации: Боб уверен, что говорил с Алисой, а она с ним сеанс не открывала
    if (s.b === 2 && s.claim === 'A' && s.peer !== 'B')
      return { attack: s.trace, states, leaked: atoms(s).includes('Nb') };
    queue.push(...moves(s, fixed));
  }
  return { attack: null, states, leaked: false };
}
