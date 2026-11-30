<!--ФОРЖ:МУЗА:НАЧАЛО-->
<div align="center">
  <img src="https://cdn.jsdelivr.net/gh/rtynbirf/cell-rs@main/repo-muse.svg" width="100%" alt="Муза cell-rs: мастерская КЛАДКА RUST, кузня ПОЛИМАТ, раунд 12 · REVE=РЕВО" />
  <br/>
  <img src="https://cdn.jsdelivr.net/gh/rtynbirf/cell-rs@main/forge-divider.svg" width="62%" alt="делитель мастерской КЛАДКА RUST" />
</div>
<!--ФОРЖ:МУЗА:КОНЕЦ-->

<!--ФОРЖ:ПАСПОРТ:НАЧАЛО-->
<div align="center">
  <img src="revo-page.svg" width="100%" alt="РЕВО-паспорт страницы cell-rs №23 в каноне ORNAMENTAL MYTHO-REALISM: орнаментальная решётка, медальон-миф, строение файлов, лексикон — по фактическому контенту" />
</div>

| ФАЙЛОВ | ПАПОК | КОММИТОВ | ОБНОВЛЕНО | РЕЛИЗОВ |
|---:|---:|---:|---|---:|
| 66 | 17 | 193 | 2026-11-30 | 1 |
<!--ФОРЖ:ПАСПОРТ:КОНЕЦ-->

# cell-rs

<div align="center">

<a href="https://github.com/rtynbirf/cell-rs"><img src="banner.png" width="100%" alt="cell-rs — штандарт мастерской в каноне ORNAMENTAL MYTHO-REALISM"></a>

</div>





# cell-rs

<div align="center">

<a href="https://github.com/rtynbirf/cell-rs"><img src="banner.png" width="100%" alt="cell-rs — штандарт мастерской в каноне ORNAMENTAL MYTHO-REALISM"></a>

</div>

<div align="center">
  <img src="https://cdn.jsdelivr.net/gh/rtynbirf/cell-rs@main/banner.png" alt="cell-rs — Первая Rust-клетка роя: ядро контура сверки" width="100%">
</div>







# cell-rs — первая Rust-клетка роя

<p align="center"><img src="https://cdn.jsdelivr.net/gh/rtynbirf/cell-rs@main/.github/social-preview.png" alt="cell-rs" width="100%"></p>


Ядро контура сверки на Rust, без единой зависимости: клетка сама себе хеш.

## Что внутри (v0.1, честные границы)

- `Tolerance` + `reconcile()` — двухступенчатый допуск (deadband/eps), та же
  семантика, что у Python-ядра `runtime-protocol/blood.py` (приёмки гоняют
  ОДНИ И ТЕ ЖЕ векторы: 0.505→Nominal, 0.53→Nominal, 0.60→Drift).
- `sha256` с нуля (FIPS 180-4) — векторы NIST в приёмках.
- Байт-цепь `seal_line`/`verify_chain`: `seq|payload|prev_hash|hash`,
  генезис = 64 нуля; подмена середины и разрыв ловятся (tamper-evident).

## Честные границы

JSON-конверт крови (канон с сортировкой ключей из `blood.py`) не реализован —
придёт с serde, когда клетка вырастет. Сегодня клетка сверяет СЕМАНТИКУ
допуска и ЦЕПЬ, а не сериализацию. Это заявлено, а не спрятано.

## Метаболизм

```bash
cargo test   # приёмки (fail-closed)
make verify  # то же самое короткой командой
```

Компилятор клетки — CI GitHub Actions (у клетки нет собственного хоста;
красный прогон = клетка больна, зелёный = жива).

## Пин

Пин этой клетки хранится в геноме `cell-swarm/swarm.json`. Пин «по памяти»
не вносится — только живой SHA (make pins / ls-remote).

## Тропа-близнец

В ядре (runtime-protocol@1886123) живёт `rust_trail/` — канон+sha256 std-only
с золотыми пробами Python-ядра байт-в-байт (ADR-0005 ядра). Это тропа КАНОНА
внутри ядра; `cell-rs` — самостоятельная КЛЕТКА (Tolerance/reconcile/Phase +
байт-цепь + мембрана + свой CI). Кровь одна: приёмки обеих троп гоняют одну
семантику допуска. Схождение двух рук на одной семантике — факт роя, не копия.

<!--ФОРЖ:ПОДВАЛ-->
---

<div align="center">
  <sub>◆ картина и штандарт — ручная ковка <a href="https://github.com/rtynbirf">КУЗНИ ПОЛИМАТ</a> · ЧЕЛОВЕК=АККАУНТ=PID1 ◆</sub>
</div>
