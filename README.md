# 🛡️ Agente para Detecção de Vulnerabilidades em Arquiteturas

Um agente inteligente desenvolvido para analisar arquiteturas de sistemas e identificar possíveis vulnerabilidades de segurança, utilizando técnicas de machine learning e análise estática.

## 🚀 Funcionalidades

- **Análise de Arquiteturas**: Analisa diagramas, código e documentação de sistemas
- **Detecção de Vulnerabilidades**: Identifica vulnerabilidades comuns em arquiteturas
- **IA Avançada**: Utiliza modelos de linguagem para análise contextual
- **Relatórios Detalhados**: Gera relatórios de segurança abrangentes
- **Interface Web**: API REST e interface web para análise
- **CLI**: Interface de linha de comando para uso rápido

## 🏗️ Arquitetura do Sistema

```
src/
├── core/           # Lógica principal do agente
├── detectors/      # Detectores de vulnerabilidades
├── models/         # Modelos de dados e IA
├── api/           # API REST
├── cli/           # Interface de linha de comando
├── utils/         # Utilitários e helpers
└── web/           # Interface web
```

## 🛠️ Instalação

1. Clone o repositório:
```bash
git clone <url-do-repositorio>
cd -Criando-um-Agente-para-Detec-o-de-Vulnerabilidades-em-Arquiteturas
```

2. Instale as dependências:
```bash
pip install -r requirements.txt
```

3. Execute o agente:
```bash
python -m src.cli.main
```

## 📖 Uso

### Interface de Linha de Comando
```bash
# Análise básica
python -m src.cli.main analyze --input arquitetura.yaml

# Análise detalhada com relatório
python -m src.cli.main analyze --input arquitetura.yaml --output relatorio.html --detailed

# Análise de diretório
python -m src.cli.main analyze --input ./projeto/ --recursive

# Análise de imagem de arquitetura
python examples/image_analysis_example.py caminho/para/diagrama.png
```

### API REST
```bash
# Iniciar servidor
python -m src.api.main

# Endpoint de análise
curl -X POST "http://localhost:8000/analyze" \
     -H "Content-Type: application/json" \
     -d '{"architecture": "conteudo_da_arquitetura"}'
```

## 🔍 Tipos de Vulnerabilidades Detectadas

- **Vulnerabilidades de Rede**: Exposição de portas, falta de firewall
- **Vulnerabilidades de Autenticação**: Senhas fracas, falta de MFA
- **Vulnerabilidades de Autorização**: Privilégios excessivos
- **Vulnerabilidades de Dados**: Dados sensíveis não criptografados
- **Vulnerabilidades de Configuração**: Configurações padrão inseguras
- **Vulnerabilidades de Dependências**: Bibliotecas com CVE conhecidos
- **Vulnerabilidades em Imagens**: Análise de diagramas de arquitetura usando OCR e visão computacional

## 🤖 Modelos de IA

O agente utiliza modelos de linguagem avançados para:
- Análise contextual de arquiteturas
- Identificação de padrões de vulnerabilidade
- Geração de recomendações de segurança
- Análise de código e documentação

## 📊 Exemplos de Saída

### Relatório de Vulnerabilidades
```
🔍 Análise de Segurança - Sistema E-commerce
============================================

🚨 VULNERABILIDADES CRÍTICAS (3)
- Banco de dados exposto na internet
- Falta de autenticação na API de pagamentos
- Senhas em texto plano no código

⚠️ VULNERABILIDADES MÉDIAS (5)
- Falta de rate limiting
- Logs não criptografados
- Configuração padrão de servidor

✅ RECOMENDAÇÕES
- Implementar firewall de aplicação
- Adicionar autenticação JWT
- Criptografar dados sensíveis
```

## 🧪 Testes

```bash
# Executar todos os testes
python -m pytest

# Executar testes específicos
python -m pytest tests/test_detectors.py

# Cobertura de código
python -m pytest --cov=src

# Testar detector de imagem
python examples/image_analysis_example.py
```

## 🤝 Contribuição

Contribuições são bem-vindas! Por favor, leia o arquivo `CONTRIBUTING.md` para detalhes sobre como contribuir.


