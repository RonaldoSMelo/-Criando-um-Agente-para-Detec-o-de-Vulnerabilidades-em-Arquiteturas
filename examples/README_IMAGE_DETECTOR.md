# 🔍 Detector de Vulnerabilidades em Imagens de Arquitetura

Este documento explica como usar o `ImageArchitectureDetector` para analisar diagramas de arquitetura em formato de imagem e identificar possíveis vulnerabilidades de segurança.

## 🚀 Funcionalidades

O detector de imagem oferece as seguintes capacidades:

### 📝 Análise de Texto (OCR)
- **EasyOCR**: Sistema principal de OCR (mais robusto)
- **Tesseract**: Sistema de fallback
- **Suporte multilíngue**: Português e Inglês
- **Detecção de padrões**: Identifica palavras-chave relacionadas a vulnerabilidades

### 🎨 Análise Visual
- **Detecção de componentes**: Identifica formas e estruturas na imagem
- **Análise de contornos**: Detecta componentes retangulares, circulares e complexos
- **Análise de tamanho**: Identifica componentes críticos baseado em área

### 🌐 Análise de Topologia
- **Detecção de conexões**: Identifica linhas de comunicação entre componentes
- **Análise de conectividade**: Avalia complexidade da arquitetura
- **Detecção de padrões**: Identifica arquiteturas altamente conectadas

### 🔍 Detecção de Padrões
- **Análise de cores**: Detecta indicadores visuais de alerta (ex: vermelho)
- **Padrões suspeitos**: Identifica estruturas que podem indicar problemas

## 📋 Formatos Suportados

- **PNG** - Formato recomendado para melhor qualidade
- **JPG/JPEG** - Formato comum, boa compatibilidade
- **BMP** - Formato não comprimido
- **TIFF** - Formato de alta qualidade
- **GIF** - Formato básico (limitado a 256 cores)

## 🛠️ Instalação das Dependências

### Dependências Principais
```bash
pip install opencv-python==4.8.1.78
pip install pytesseract==0.3.10
pip install pillow==10.1.0
pip install easyocr==1.7.0
pip install imageio==2.33.0
pip install scikit-image==0.22.0
```

### Dependências do Sistema (Linux/macOS)
```bash
# Ubuntu/Debian
sudo apt-get install tesseract-ocr
sudo apt-get install libtesseract-dev

# macOS
brew install tesseract

# CentOS/RHEL
sudo yum install tesseract
sudo yum install tesseract-devel
```

### Dependências do Sistema (Windows)
1. Baixe o Tesseract para Windows: https://github.com/UB-Mannheim/tesseract/wiki
2. Instale e adicione ao PATH do sistema
3. Ou especifique o caminho no código:
   ```python
   import pytesseract
   pytesseract.pytesseract.tesseract_cmd = r'C:\Program Files\Tesseract-OCR\tesseract.exe'
   ```

## 📖 Uso Básico

### 1. Análise de Imagem Simples
```python
from src.detectors.image_detector import ImageArchitectureDetector

# Criar detector
detector = ImageArchitectureDetector()

# Analisar imagem
vulnerabilities = await detector.detect("caminho/para/imagem.png")

# Exibir resultados
for vuln in vulnerabilities:
    print(f"- {vuln.title}: {vuln.description}")
```

### 2. Verificar Capacidades
```python
capabilities = detector.get_capabilities()
print(f"OCR habilitado: {capabilities['ocr_enabled']}")
print(f"Formatos suportados: {capabilities['supported_formats']}")
```

### 3. Análise de Dados Binários
```python
# Ler arquivo como bytes
with open("imagem.png", "rb") as f:
    image_data = f.read()

# Analisar dados binários
vulnerabilities = await detector.detect(image_data)
```

## 🔧 Configuração Avançada

### Configurações do Detector
```python
config = {
    "min_confidence": 0.7,        # Confiança mínima do OCR
    "min_component_size": 200,     # Tamanho mínimo de componente
    "max_component_size": 15000,   # Tamanho máximo de componente
}

detector = ImageArchitectureDetector(config)
```

### Padrões de Vulnerabilidade Personalizados
```python
# Adicionar novos padrões
detector.vulnerability_patterns["custom_pattern"] = [
    "palavra_chave1",
    "palavra_chave2"
]
```

## 📊 Exemplos de Uso

### Exemplo 1: Análise de Arquivo
```python
import asyncio
from pathlib import Path

async def analyze_file():
    image_path = Path("diagrama_arquitetura.png")
    
    if not image_path.exists():
        print("Arquivo não encontrado!")
        return
    
    detector = ImageArchitectureDetector()
    vulnerabilities = await detector.detect(image_path)
    
    print(f"Vulnerabilidades encontradas: {len(vulnerabilities)}")
    for vuln in vulnerabilities:
        print(f"🚨 {vuln.title} ({vuln.level})")

# Executar
asyncio.run(analyze_file())
```

### Exemplo 2: Análise de Múltiplas Imagens
```python
import asyncio
from pathlib import Path

async def analyze_directory():
    image_dir = Path("diagramas/")
    detector = ImageArchitectureDetector()
    
    for image_file in image_dir.glob("*.png"):
        print(f"Analisando: {image_file.name}")
        vulnerabilities = await detector.detect(image_file)
        print(f"  - {len(vulnerabilities)} vulnerabilidades encontradas")

# Executar
asyncio.run(analyze_directory())
```

### Exemplo 3: Integração com CLI
```python
# Adicionar ao scanner principal
from src.core.scanner import VulnerabilityScanner
from src.detectors.image_detector import ImageArchitectureDetector

scanner = VulnerabilityScanner()
scanner.add_detector(ImageArchitectureDetector())

# O scanner automaticamente usará o detector de imagem para arquivos de imagem
```

## 🚨 Tipos de Vulnerabilidades Detectadas

### Baseadas em Texto (OCR)
- **Banco de dados exposto**: Detecta palavras como "database", "mysql", "internet"
- **Autenticação fraca**: Identifica "password", "admin", "default"
- **Protocolos inseguros**: Detecta "http://", "ftp://", "telnet"
- **Portas expostas**: Identifica "port 3306", "port 80", "exposed"

### Baseadas em Análise Visual
- **Componentes críticos**: Detecta componentes grandes que podem ser servidores
- **Arquitetura complexa**: Identifica estruturas com muitos componentes
- **Conexões excessivas**: Detecta arquiteturas altamente conectadas
- **Conexões de longa distância**: Identifica componentes distribuídos

### Baseadas em Padrões
- **Alertas visuais**: Detecta uso excessivo de cores de alerta (ex: vermelho)
- **Indicadores de risco**: Identifica padrões visuais suspeitos

## 📈 Melhorando a Detecção

### 1. Pré-processamento de Imagem
```python
import cv2
import numpy as np

def preprocess_image(image_path):
    # Carregar imagem
    image = cv2.imread(image_path)
    
    # Converter para escala de cinza
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    
    # Aplicar filtros para melhorar OCR
    blurred = cv2.GaussianBlur(gray, (5, 5), 0)
    thresh = cv2.threshold(blurred, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1]
    
    return thresh

# Usar imagem pré-processada
processed_image = preprocess_image("imagem.png")
vulnerabilities = await detector.detect(processed_image)
```

### 2. Configurações de OCR Otimizadas
```python
# Para EasyOCR
detector.ocr_reader = easyocr.Reader(
    ['en', 'pt'], 
    gpu=False,  # Usar CPU se GPU não estiver disponível
    model_storage_directory='./models'  # Cache local de modelos
)

# Para Tesseract
import pytesseract
pytesseract.pytesseract.tesseract_cmd = '/usr/bin/tesseract'
```

### 3. Padrões Personalizados
```python
# Adicionar padrões específicos da sua organização
custom_patterns = {
    "internal_services": [
        "servico_interno",
        "api_privada",
        "database_local"
    ],
    "security_controls": [
        "firewall",
        "waf",
        "ids",
        "ips"
    ]
}

detector.vulnerability_patterns.update(custom_patterns)
```

## 🔍 Solução de Problemas

### Problema: OCR não funciona
```python
# Verificar se o OCR está funcionando
capabilities = detector.get_capabilities()
if not capabilities['ocr_enabled']:
    print("OCR não está funcionando. Verifique a instalação.")
    
# Tentar inicializar manualmente
try:
    import easyocr
    detector.ocr_reader = easyocr.Reader(['en', 'pt'])
    print("EasyOCR inicializado manualmente")
except Exception as e:
    print(f"Erro ao inicializar EasyOCR: {e}")
```

### Problema: Imagem não carrega
```python
# Verificar se a imagem é válida
import cv2
image = cv2.imread("imagem.png")
if image is None:
    print("Erro ao carregar imagem. Verifique o formato e caminho.")

# Verificar formato suportado
supported_formats = detector.get_supported_formats()
file_extension = Path("imagem.png").suffix.lower()
if file_extension not in supported_formats:
    print(f"Formato não suportado: {file_extension}")
```

### Problema: Performance lenta
```python
# Reduzir resolução da imagem para melhorar performance
def resize_image(image_path, max_width=800):
    image = cv2.imread(image_path)
    height, width = image.shape[:2]
    
    if width > max_width:
        ratio = max_width / width
        new_width = max_width
        new_height = int(height * ratio)
        resized = cv2.resize(image, (new_width, new_height))
        return resized
    
    return image

# Usar imagem redimensionada
resized_image = resize_image("imagem_grande.png")
vulnerabilities = await detector.detect(resized_image)
```

## 📚 Recursos Adicionais

### Documentação
- [OpenCV Python Tutorials](https://docs.opencv.org/4.x/d6/d00/tutorial_py_root.html)
- [EasyOCR Documentation](https://github.com/JaidedAI/EasyOCR)
- [Tesseract Documentation](https://tesseract-ocr.github.io/)

### Exemplos de Imagens
- `examples/arquitetura_exemplo.png` - Diagrama de exemplo
- `examples/architecture_diagram.jpg` - Diagrama em inglês
- `examples/diagram.png` - Diagrama simples

### Scripts de Exemplo
- `examples/image_analysis_example.py` - Script completo de análise
- `examples/frontend_example.html` - Interface web de exemplo

## 🤝 Contribuição

Para contribuir com melhorias no detector de imagem:

1. **Reportar bugs**: Abra uma issue com detalhes do problema
2. **Sugerir melhorias**: Proponha novas funcionalidades
3. **Enviar pull requests**: Implemente correções ou melhorias
4. **Adicionar testes**: Crie testes para novas funcionalidades
5. **Melhorar documentação**: Atualize este arquivo conforme necessário

## 📞 Suporte

Se você encontrar problemas ou tiver dúvidas:

1. Verifique se todas as dependências estão instaladas
2. Consulte a seção de solução de problemas
3. Abra uma issue no repositório
4. Entre em contato com a equipe de desenvolvimento

---

**Nota**: O detector de imagem é uma funcionalidade experimental e pode não detectar todas as vulnerabilidades. Sempre revise manualmente os resultados e use como complemento à análise humana.
