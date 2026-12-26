// Сценарии атак. Каждый возвращает шаги для диаграммы и итог; криптография — Web Crypto.
import { analyze, show } from './analyzer.js';

const subtle = globalThis.crypto.subtle;
const text = new TextEncoder(), untext = new TextDecoder();
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const short = buf => hex(buf).slice(0, 16) + '…';
const random = n => globalThis.crypto.getRandomValues(new Uint8Array(n));
export const xor = (a, b) => a.slice(0, Math.min(a.length, b.length)).map((v, i) => v ^ b[i]);
const msg = (from, to, label, note, extra = {}) => ({ from, to, label, note, ...extra });

export function modpow(base, exp, mod) {
  let r = 1n;
  for (base %= mod; exp > 0n; exp >>= 1n, base = base * base % mod)
    if (exp & 1n) r = r * base % mod;
  return r;
}

// 1. Диффи–Хеллман без аутентификации: атака «человек посередине»
async function diffieHellman(fixed) {
  const p = 2147483647n, g = 7n;               // учебные параметры, для защиты малы
  const secret = () => BigInt(new DataView(random(4).buffer).getUint32(0)) % (p - 3n) + 2n;
  const [a, b, e] = [secret(), secret(), secret()];
  const A = modpow(g, a, p), B = modpow(g, b, p), E = modpow(g, e, p);
  if (!fixed) {
    const kA = modpow(E, a, p), kB = modpow(E, b, p);
    return { steps: [
      msg('A', 'E', `A = ${A}`, 'Алиса отправляет открытое значение g^a mod p'),
      msg('E', 'B', `E = ${E}`, 'Ева подменяет его своим значением', { bad: true }),
      msg('B', 'E', `B = ${B}`, 'Боб отвечает значением g^b mod p'),
      msg('E', 'A', `E = ${E}`, 'Ева снова подменяет значение', { bad: true, learns: `ключ с Алисой ${kA}, ключ с Бобом ${kB}` })
    ], broken: modpow(E, e, p) !== 0n && modpow(A, e, p) === kA && modpow(B, e, p) === kB,
      verdict: 'Алиса и Боб получили разные ключи, и Ева знает оба: она читает и изменяет весь трафик.' };
  }
  const alg = { name: 'ECDSA', namedCurve: 'P-256' }, sign = { name: 'ECDSA', hash: 'SHA-256' };
  const keys = await subtle.generateKey(alg, false, ['sign', 'verify']);
  const sig = await subtle.sign(sign, keys.privateKey, text.encode(`A:${A}`));
  const accepted = await subtle.verify(sign, keys.publicKey, sig, text.encode(`A:${E}`));
  return { steps: [
    msg('A', 'E', `A = ${A}, подпись ${short(sig)}`, 'Алиса подписывает своё значение (ECDSA)'),
    msg('E', 'B', `E = ${E}, та же подпись`, 'Ева подменяет значение, но подписать его не может', { bad: true }),
    msg('B', 'B', 'подпись неверна — обмен прерван', 'Боб проверяет подпись открытым ключом Алисы')
  ], broken: accepted, verdict: 'Подмена обнаружена: открытый ключ подписи Алисы известен Бобу заранее.' };
}

// 2. Повтор перехваченного сообщения
async function replay(fixed) {
  const key = await subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  const order = fixed ? `перевод 100 руб., №${hex(random(4))}` : 'перевод 100 руб.';
  const tag = await subtle.sign('HMAC', key, text.encode(order));
  const seen = new Set();
  let balance = 1000;
  const bank = async () => {
    if (!await subtle.verify('HMAC', key, tag, text.encode(order))) return false;
    if (fixed && seen.has(order)) return false;
    seen.add(order); balance -= 100; return true;
  };
  await bank();
  const first = balance, again = await bank();
  return { steps: [
    msg('A', 'B', `${order} + HMAC ${short(tag)}`, `Банк (Боб) проверяет код и выполняет: на счёте ${first}`, { learns: `копия сообщения «${order}»` }),
    msg('E', 'B', 'та же пара «сообщение + HMAC»', 'Ева повторяет перехваченное, не зная ключа', { bad: true }),
    msg('B', 'B', again ? `выполнено ещё раз: на счёте ${balance}` : 'номер уже был — отклонено',
      again ? 'Код подлинности верен, а свежесть никто не проверяет' : 'Банк хранит номера выполненных операций', { bad: again })
  ], broken: again, verdict: again
    ? 'Деньги списаны дважды: HMAC защищает целостность, но не от повтора.'
    : 'Повтор отклонён: уникальный номер входит в данные под HMAC.' };
}

// 3. Повторное использование счётчика в AES-CTR
async function ctrReuse(fixed) {
  const key = await subtle.generateKey({ name: 'AES-CTR', length: 128 }, false, ['encrypt']);
  const iv1 = random(16), iv2 = fixed ? random(16) : iv1;
  const p1 = text.encode('PAY 0100 TO BOB.'), p2 = text.encode('PIN 7391 SECRET!');
  const encrypt = async (iv, p) => new Uint8Array(await subtle.encrypt({ name: 'AES-CTR', counter: iv, length: 64 }, key, p));
  const c1 = await encrypt(iv1, p1), c2 = await encrypt(iv2, p2);
  const guess = xor(xor(c1, c2), p1);
  const broken = untext.decode(guess) === untext.decode(p2);
  return { steps: [
    msg('A', 'B', `c1 = ${short(c1)}`, 'Первое сообщение; его текст Еве известен', { learns: `p1 = ${untext.decode(p1)}` }),
    msg('A', 'B', `c2 = ${short(c2)}`, fixed ? 'Второе сообщение с новым счётчиком' : 'Второе сообщение с тем же ключом и счётчиком', { bad: !fixed }),
    msg('E', 'E', `c1 ⊕ c2 ⊕ p1 = ${broken ? untext.decode(guess) : short(guess)}`,
      broken ? 'Гамма сократилась: Ева получила второй текст' : 'Гаммы разные: получается случайный шум', { bad: broken })
  ], broken, verdict: broken
    ? 'Секрет раскрыт без взлома AES: нарушено требование уникальности счётчика.'
    : 'Со свежим счётчиком перехваченные шифртексты ничего не дают этой атаке.' };
}

// 4. Нидхем–Шредер: след атаки находит анализатор, а не заранее записанный сценарий
async function needhamSchroeder(fixed) {
  const found = analyze(false), checked = analyze(fixed);
  const steps = found.attack.map(e => msg(e.from, e.to, show(e.msg), e.note, { bad: e.from === 'E' }));
  if (!fixed) {
    steps.at(-1).learns = 'Na и Nb — общие «секреты» сеанса';
    return { steps, broken: true, states: checked.states,
      verdict: `Атака Лоу найдена перебором (${checked.states} состояний): Боб уверен, что говорит с Алисой.` };
  }
  return { steps: [...steps.slice(0, 2), msg('B', 'E', '{Na, Nb, B}pk(A)', 'Исправление: Боб называет себя'),
    msg('E', 'A', '{Na, Nb, B}pk(A)', 'Ева пересылает ответ Алисе', { bad: true }),
    msg('A', 'A', 'ждала Еву, видит B — отказ', 'Алиса прерывает сеанс')],
    broken: checked.attack !== null, states: checked.states,
    verdict: `Атака не найдена: перебраны все ${checked.states} достижимых состояний модели.` };
}

export const SCENARIOS = [
  { id: 'dh', title: 'Подмена ключей Диффи–Хеллмана', run: diffieHellman,
    weak: 'Открытые значения не подписаны', fix: 'Подпись значений ECDSA' },
  { id: 'replay', title: 'Повтор сообщения', run: replay,
    weak: 'Нет проверки свежести', fix: 'Уникальный номер под HMAC' },
  { id: 'ctr', title: 'Повтор счётчика AES-CTR', run: ctrReuse,
    weak: 'Один счётчик для двух сообщений', fix: 'Новый счётчик каждый раз' },
  { id: 'ns', title: 'Нидхем–Шредер: атака Лоу', run: needhamSchroeder,
    weak: 'В ответе нет имени отвечающего', fix: 'Исправление Лоу' }
];
