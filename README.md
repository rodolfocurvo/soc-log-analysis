[🇧🇷 Português](README.md) · [🇺🇸 English](README.en.md) · [🇪🇸 Español](README.es.md)

# Análise de Logs estilo SOC

Investigação defensiva de logs de autenticação, simulando a rotina de um analista SOC N1: triagem, correlação de eventos, linha do tempo, indicadores de comprometimento e recomendações de contenção.

## Relatórios

| # | Caso | Resumo |
|---|---|---|
| 01 | [Força bruta SSH com comprometimento](relatorios/01-investigacao-forca-bruta-ssh.md) | 214 tentativas de um IP externo, conta `deploy` comprometida, leitura de `/etc/shadow` e download de payload |

## Dados

O log analisado (`dados/auth.log`, 377 linhas) é um cenário sintético criado para estudo, com padrões realistas de tráfego legítimo e de ataque.

## Técnicas utilizadas

- Contagem e agrupamento de eventos com `grep`, `sort` e `uniq`
- Correlação falha → sucesso para confirmar comprometimento
- Leitura de eventos `sudo` para mapear pós-exploração
- Linha de base de tráfego legítimo para separar ruído de ataque
