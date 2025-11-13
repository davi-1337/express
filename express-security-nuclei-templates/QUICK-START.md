# 🚀 Quick Start Guide - Express.js Security Scanner

## Instalação Rápida

### 1. Instalar Nuclei
```bash
# Linux/Mac
go install -v github.com/projectdiscovery/nuclei/v2/cmd/nuclei@latest

# Ou via Docker
docker pull projectdiscovery/nuclei:latest
```

### 2. Baixar os Templates
```bash
cd express-security-nuclei-templates/
```

## Uso Básico

### Scan Simples
```bash
nuclei -t . -u https://seu-app-express.com
```

### Scan com Output
```bash
nuclei -t . -u https://seu-app-express.com -o resultados.txt
```

### Scan JSON
```bash
nuclei -t . -u https://seu-app-express.com -json -o resultados.json
```

## Scans por Prioridade

### 🔴 Apenas CRÍTICO (Recomendado Primeiro!)
```bash
nuclei -t . -severity critical -u https://seu-app-express.com
```

### 🔴 CRÍTICO + HIGH
```bash
nuclei -t . -severity critical,high -u https://seu-app-express.com
```

### 🟡 MEDIUM + LOW
```bash
nuclei -t . -severity medium,low -u https://seu-app-express.com
```

## Scans Específicos

### Prototype Pollution (CRÍTICO)
```bash
nuclei -t express-prototype-pollution-query-parser.yaml -u https://seu-app-express.com
```

### Trust Proxy (HIGH)
```bash
nuclei -t express-trust-proxy-misconfiguration.yaml -u https://seu-app-express.com
```

### Headers de Segurança
```bash
nuclei -t express-missing-security-headers.yaml -u https://seu-app-express.com
```

## Scan de Múltiplos Alvos

### Criar arquivo de alvos
```bash
cat > alvos.txt << 'TARGETS'
https://app1.exemplo.com
https://app2.exemplo.com
https://app3.exemplo.com
TARGETS
```

### Executar scan
```bash
nuclei -t . -l alvos.txt -o resultados.txt
```

## Exemplos de Output

### Vulnerabilidade Encontrada
```
[express-x-powered-by-disclosure] [http] [low] https://exemplo.com
[express-missing-security-headers] [http] [medium] https://exemplo.com
[express-prototype-pollution-query-parser] [http] [critical] https://exemplo.com
```

## Próximos Passos

1. ✅ Execute o scan
2. 📋 Revise os resultados
3. 🛠️ Aplique as correções (veja README.md)
4. 🔄 Execute novamente para validar

## Troubleshooting

### Nuclei não encontrado
```bash
# Adicione ao PATH
export PATH=$PATH:~/go/bin
```

### Rate limiting
```bash
# Adicione delay entre requisições
nuclei -t . -u https://exemplo.com -rate-limit 10
```

### Timeout
```bash
# Aumente o timeout
nuclei -t . -u https://exemplo.com -timeout 30
```

## Documentação Completa

- 📖 README.md - Documentação completa
- 🇧🇷 EXECUTIVE-SUMMARY-PT-BR.md - Resumo executivo em português
- 🔒 Cada template .yaml tem documentação inline

