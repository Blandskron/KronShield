# Informe de Benchmark Reproducible — KronShield (`KF-T09` / `F03`)

- **Protocolo:** KronForge `engineering-protocols.benchmark` (datos 100% sintéticos, ejecución hermética sin red, `execution: disabled`).
- **Script reproducible:** [scripts/benchmark_offline.py](../../scripts/benchmark_offline.py)
- **Comando ejecutado:** `uv run --no-sync python scripts/benchmark_offline.py`
- **Entorno de medición:** Python `3.10.21` · `Windows-10-10.0.26300-SP0` · modo determinista offline.
- **SLO objetivo:** Latencia p95 por sesión `< 500 ms` (`SLO_P95_MS = 500.0`).

## 1. Carga medida por sesión sintética

Cada sesión ejecuta de extremo a extremo:
1. `event_review` (lote de 40 eventos `identity-audit`),
2. `coverage_review` (escenario de 5 controles en ventanas UTC),
3. `code_review` (proyección SARIF con 10 ubicaciones mapeadas a OWASP ASVS 5.0.0 / NIST SSDF 1.1),
4. `capture_review` (par HTTP XSS + baseline),
5. `render_analysis_report` (generación HTML congelada).

## 2. Resultados medidos (5 iteraciones por escala)

| Sesiones | p50 / sesión (ms) | p95 / sesión (ms) | p95 lote completo (ms) | Memoria pico `tracemalloc` (MiB) | SLO `< 500 ms` |
|---:|---:|---:|---:|---:|:---:|
| **1** | 0.51 | 0.76 | 0.76 | 0.07 | **PASS** |
| **5** | 0.48 | 0.71 | 2.90 | 0.05 | **PASS** |
| **20** | 0.50 | 0.62 | 10.85 | 0.07 | **PASS** |

## 3. Conclusión y alcance

- El motor determinista offline de KronShield escala linealmente hasta 20 sesiones con p95 por sesión `<= 0.76 ms` (más de 650× por debajo del SLO de `500 ms`) y consumo de memoria Python acotado (`<= 0.07 MiB` pico).
- **Limitación registrada:** Este benchmark valida la ruta determinista hermética. El perfil optativo de inferencia local (`compose.inference.yaml` con `llama.cpp` + `Qwen2.5-1.5B-Instruct` GGUF) depende del hardware CPU/GPU del despliegue y se evalúa por separado al habilitar ese perfil.
