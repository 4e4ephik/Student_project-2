import test from 'node:test';
import assert from 'node:assert';
import { analyze, show } from '../js/analyzer.js';
import { SCENARIOS, modpow, xor } from '../js/scenarios.js';
import { cdf } from '../js/birthday.js';

for (const s of SCENARIOS) {
  test(`${s.title}: уязвимый вариант взламывается`, async () => assert.equal((await s.run(false)).broken, true));
  test(`${s.title}: исправленный вариант устойчив`, async () => assert.equal((await s.run(true)).broken, false));
}
test('анализатор находит атаку Лоу в известном виде', () => {
  const trace = analyze(false).attack.map(e => `${e.from}>${e.to} ${show(e.msg)}`);
  assert.deepEqual(trace, ['A>E {Na, A}pk(E)', 'E>B {Na, A}pk(B)', 'B>E {Na, Nb}pk(A)',
    'E>A {Na, Nb}pk(A)', 'A>E {Nb}pk(E)', 'E>B {Nb}pk(B)']);
});
test('с исправлением Лоу атаки в модели нет', () => assert.equal(analyze(true).attack, null));
test('вспомогательные функции', () => {
  assert.equal(modpow(4n, 13n, 497n), 445n);
  assert.deepEqual(xor(new Uint8Array([5, 6]), new Uint8Array([3, 3])), new Uint8Array([6, 5]));
  assert.equal(cdf(1, 365), 0);
  assert.ok(Math.abs(cdf(23, 365) - 0.5073) < 1e-4);   // классический парадокс дней рождения
});
