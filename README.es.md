[Português](README.md) · [English](README.en.md) · **Español**

# Análisis de Logs estilo SOC

Investigación defensiva de logs de autenticación, simulando la rutina de un analista SOC N1: triaje, correlación de eventos, línea de tiempo, indicadores de compromiso y recomendaciones de contención.

## Informes

| # | Caso | Resumen |
|---|---|---|
| 01 | [Fuerza bruta SSH con compromiso](informes/01-investigacion-fuerza-bruta-ssh.md) | 214 intentos desde una IP externa, cuenta `deploy` comprometida, lectura de `/etc/shadow` y descarga de payload |

## Datos

El log analizado (`dados/auth.log`, 377 líneas) es un escenario sintético creado para estudio, con patrones realistas de tráfico legítimo y de ataque.

## Técnicas utilizadas

- Conteo y agrupación de eventos con `grep`, `sort` y `uniq`
- Correlación falla → éxito para confirmar el compromiso
- Lectura de eventos `sudo` para mapear la postexplotación
- Línea base de tráfico legítimo para separar ruido de ataque
