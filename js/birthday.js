// Эксперимент «парадокс дней рождения»: сколько хешей нужно до первой коллизии n-битного хеша

// Точная функция распределения P(K <= k) для N равновероятных значений
export function cdf(k, N) {
  let none = 1;
  for (let i = 0; i < k; i++) none *= 1 - i / N;
  return 1 - none;
}

// hash(строка) -> 32-битное число (может быть асинхронной)
export async function experiment(bits, trials, hash, seed = 'tpu') {
  const N = 2 ** bits, ks = [];
  for (let t = 0; t < trials; t++) {
    const seen = new Set();
    let k = 0, h;
    do { h = (await hash(`${seed}:${t}:${k}`)) >>> (32 - bits); k++; }
    while (!seen.has(h) && seen.add(h));
    ks.push(k);
  }
  // Критерий хи-квадрат: при верной гипотезе u равномерны на [0, 1].
  // Распределение дискретно, поэтому u берётся случайно внутри скачка функции распределения.
  const bins = new Array(10).fill(0);
  for (let t = 0; t < trials; t++) {
    const lo = cdf(ks[t] - 1, N), hi = cdf(ks[t], N);
    const r = (await hash(`${seed}:u:${t}`)) / 2 ** 32;
    bins[Math.min(9, Math.floor((lo + r * (hi - lo)) * 10))]++;
  }
  const expected = trials / 10;
  const chi2 = bins.reduce((s, o) => s + (o - expected) ** 2 / expected, 0);
  const mean = ks.reduce((s, k) => s + k, 0) / trials;
  const sd = Math.sqrt(ks.reduce((s, k) => s + (k - mean) ** 2, 0) / (trials - 1));
  return { bits, trials, mean, sd, theory: Math.sqrt(Math.PI * N / 2) + 2 / 3, bins, chi2, critical: 16.919 };
}
