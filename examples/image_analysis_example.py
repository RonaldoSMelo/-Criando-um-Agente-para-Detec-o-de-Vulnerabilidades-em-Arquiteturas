#!/usr/bin/env python3
"""
Exemplo de Uso do Detector de Imagem
====================================

Este script demonstra como usar o ImageArchitectureDetector
para analisar diagramas de arquitetura em formato de imagem.
"""

import asyncio
import logging
from pathlib import Path
import sys

# Adicionar o diretório src ao path para importar os módulos
sys.path.append(str(Path(__file__).parent.parent / "src"))

from detectors.image_detector import ImageArchitectureDetector
from utils.report_generator import ReportGenerator


async def analyze_architecture_image(image_path: str):
    """
    Analisa uma imagem de arquitetura para detectar vulnerabilidades.
    
    Args:
        image_path: Caminho para a imagem da arquitetura
    """
    print(f"🔍 Analisando imagem: {image_path}")
    print("=" * 50)
    
    # Verificar se o arquivo existe
    if not Path(image_path).exists():
        print(f"❌ Erro: Arquivo não encontrado: {image_path}")
        return
    
    try:
        # Criar instância do detector de imagem
        detector = ImageArchitectureDetector()
        
        # Verificar capacidades do detector
        capabilities = detector.get_capabilities()
        print("📋 Capacidades do Detector:")
        print(f"   - Nome: {capabilities['name']}")
        print(f"   - Descrição: {capabilities['description']}")
        print(f"   - OCR habilitado: {'✅ Sim' if capabilities['ocr_enabled'] else '❌ Não'}")
        print(f"   - Análise visual: {'✅ Sim' if capabilities['visual_analysis'] else '❌ Não'}")
        print(f"   - Análise de topologia: {'✅ Sim' if capabilities['topology_analysis'] else '❌ Não'}")
        print(f"   - Detecção de padrões: {'✅ Sim' if capabilities['pattern_detection'] else '❌ Não'}")
        print(f"   - Formatos suportados: {', '.join(capabilities['supported_formats'])}")
        print()
        
        # Analisar a imagem
        print("🔄 Iniciando análise da imagem...")
        vulnerabilities = await detector.detect(image_path)
        
        if not vulnerabilities:
            print("✅ Nenhuma vulnerabilidade detectada na imagem.")
            return
        
        # Exibir resultados
        print(f"🚨 Vulnerabilidades detectadas: {len(vulnerabilities)}")
        print()
        
        # Agrupar por nível de severidade
        high_vulns = [v for v in vulnerabilities if v.level == "High"]
        medium_vulns = [v for v in vulnerabilities if v.level == "Medium"]
        low_vulns = [v for v in vulnerabilities if v.level == "Low"]
        
        print(f"🔴 Críticas (High): {len(high_vulns)}")
        print(f"🟡 Médias (Medium): {len(medium_vulns)}")
        print(f"🟢 Baixas (Low): {len(low_vulns)}")
        print()
        
        # Exibir detalhes de cada vulnerabilidade
        for i, vuln in enumerate(vulnerabilities, 1):
            print(f"📋 Vulnerabilidade #{i}")
            print(f"   Título: {vuln.title}")
            print(f"   Descrição: {vuln.description}")
            print(f"   Componente: {vuln.component}")
            print(f"   Tipo: {vuln.vulnerability_type}")
            print(f"   Nível: {vuln.level}")
            print(f"   Impacto: {vuln.impact}")
            print(f"   Probabilidade: {vuln.likelihood}")
            print(f"   Recomendação: {vuln.recommendation}")
            if vuln.evidence:
                print(f"   Evidência: {vuln.evidence}")
            print()
        
        # Gerar relatório HTML
        await generate_html_report(vulnerabilities, image_path)
        
    except Exception as e:
        print(f"❌ Erro durante a análise: {e}")
        logging.error(f"Erro durante análise da imagem: {e}")


async def generate_html_report(vulnerabilities, image_path):
    """
    Gera um relatório HTML das vulnerabilidades detectadas.
    
    Args:
        vulnerabilities: Lista de vulnerabilidades detectadas
        image_path: Caminho da imagem analisada
    """
    try:
        print("📄 Gerando relatório HTML...")
        
        # Criar gerador de relatórios
        report_generator = ReportGenerator()
        
        # Gerar relatório detalhado
        html_report = report_generator.generate_detailed_report(
            vulnerabilities=vulnerabilities,
            architecture_info={
                "name": f"Análise de Imagem: {Path(image_path).name}",
                "description": f"Arquitetura analisada a partir da imagem: {image_path}",
                "components_count": len(set(v.component for v in vulnerabilities)),
                "analysis_date": "Análise baseada em imagem"
            }
        )
        
        # Salvar relatório
        output_path = f"relatorio_imagem_{Path(image_path).stem}.html"
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_report)
        
        print(f"✅ Relatório HTML salvo em: {output_path}")
        
    except Exception as e:
        print(f"❌ Erro ao gerar relatório: {e}")


async def analyze_multiple_images(image_directory: str):
    """
    Analisa múltiplas imagens em um diretório.
    
    Args:
        image_directory: Caminho para o diretório com imagens
    """
    print(f"📁 Analisando múltiplas imagens em: {image_directory}")
    print("=" * 50)
    
    dir_path = Path(image_directory)
    if not dir_path.exists() or not dir_path.is_dir():
        print(f"❌ Erro: Diretório não encontrado: {image_directory}")
        return
    
    # Encontrar todas as imagens
    image_extensions = {'.png', '.jpg', '.jpeg', '.bmp', '.tiff', '.gif'}
    image_files = [
        f for f in dir_path.iterdir() 
        if f.is_file() and f.suffix.lower() in image_extensions
    ]
    
    if not image_files:
        print(f"❌ Nenhuma imagem encontrada em: {image_directory}")
        return
    
    print(f"📸 Encontradas {len(image_files)} imagens para análise:")
    for img in image_files:
        print(f"   - {img.name}")
    print()
    
    # Analisar cada imagem
    total_vulnerabilities = 0
    for img_file in image_files:
        print(f"🔍 Analisando: {img_file.name}")
        vulnerabilities = await analyze_single_image(str(img_file))
        total_vulnerabilities += len(vulnerabilities)
        print("-" * 30)
    
    print(f"📊 Total de vulnerabilidades encontradas: {total_vulnerabilities}")


async def analyze_single_image(image_path: str):
    """
    Analisa uma única imagem e retorna as vulnerabilidades.
    
    Args:
        image_path: Caminho para a imagem
        
    Returns:
        Lista de vulnerabilidades detectadas
    """
    try:
        detector = ImageArchitectureDetector()
        vulnerabilities = await detector.detect(image_path)
        
        if vulnerabilities:
            print(f"   🚨 {len(vulnerabilities)} vulnerabilidades detectadas")
            for vuln in vulnerabilities:
                print(f"      - {vuln.title} ({vuln.level})")
        else:
            print("   ✅ Nenhuma vulnerabilidade detectada")
        
        return vulnerabilities
        
    except Exception as e:
        print(f"   ❌ Erro: {e}")
        return []


def main():
    """Função principal do exemplo."""
    print("🛡️  Exemplo de Uso do Detector de Imagem")
    print("=" * 50)
    
    # Configurar logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s'
    )
    
    # Exemplo de uso
    if len(sys.argv) > 1:
        image_path = sys.argv[1]
        print(f"🎯 Analisando imagem especificada: {image_path}")
        asyncio.run(analyze_architecture_image(image_path))
    else:
        print("📖 Modo de demonstração - usando imagem de exemplo")
        print()
        
        # Verificar se existe uma imagem de exemplo
        example_images = [
            "examples/arquitetura_exemplo.png",
            "examples/architecture_diagram.jpg",
            "examples/diagram.png"
        ]
        
        found_image = None
        for img in example_images:
            if Path(img).exists():
                found_image = img
                break
        
        if found_image:
            print(f"📸 Usando imagem de exemplo: {found_image}")
            asyncio.run(analyze_architecture_image(found_image))
        else:
            print("❌ Nenhuma imagem de exemplo encontrada.")
            print()
            print("💡 Para usar este script:")
            print("   1. Passe o caminho da imagem como argumento:")
            print("      python image_analysis_example.py caminho/para/imagem.png")
            print()
            print("   2. Ou coloque uma imagem na pasta 'examples/' e execute:")
            print("      python image_analysis_example.py")
            print()
            print("📋 Formatos suportados: PNG, JPG, JPEG, BMP, TIFF, GIF")


if __name__ == "__main__":
    main()
