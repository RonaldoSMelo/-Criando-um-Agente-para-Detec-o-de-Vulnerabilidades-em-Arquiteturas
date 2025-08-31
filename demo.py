#!/usr/bin/env python3
"""
Script de Demonstração do Agente de Segurança
=============================================

Este script demonstra como usar o agente para analisar arquiteturas
e detectar vulnerabilidades de segurança.
"""

import asyncio
import sys
from pathlib import Path

# Adicionar o diretório src ao path
sys.path.insert(0, str(Path(__file__).parent / "src"))

from src.core.agent import SecurityAgent
from src.models.architecture import Architecture, Component, ComponentType, TechnologyStack, SecurityLevel
from src.models.vulnerability import VulnerabilityLevel, VulnerabilityType


async def demo_basic_analysis():
    """Demonstração básica de análise."""
    print("🔍 DEMONSTRAÇÃO: Análise Básica de Arquitetura")
    print("=" * 50)
    
    # Criar uma arquitetura simples para demonstração
    architecture = Architecture(
        id="demo-simple",
        name="Arquitetura de Demonstração",
        description="Arquitetura simples para demonstrar o agente",
        components=[
            Component(
                id="web-server",
                name="Servidor Web",
                type=ComponentType.FRONTEND,
                technology=TechnologyStack.NGINX,
                host="demo.exemplo.com",
                port=80,
                security_level=SecurityLevel.PUBLIC,
                authentication_required=False,
                encryption_enabled=False,
                ssl_tls_enabled=False
            ),
            Component(
                id="database",
                name="Banco de Dados",
                type=ComponentType.DATABASE,
                technology=TechnologyStack.MYSQL,
                host="db.internal.com",
                port=3306,
                security_level=SecurityLevel.PRIVATE,
                authentication_required=True,
                encryption_enabled=True,
                ssl_tls_enabled=True
            )
        ],
        connections=[]
    )
    
    # Criar agente
    agent = SecurityAgent()
    
    # Analisar arquitetura
    print("📊 Analisando arquitetura...")
    results = await agent.analyze_architecture(
        input_path="examples/arquitetura_exemplo.yaml",
        detailed=True
    )
    
    # Mostrar resultados
    print(f"\n✅ Análise concluída!")
    print(f"📈 Total de vulnerabilidades: {results['summary']['total']}")
    print(f"🚨 Críticas: {results['summary']['critical']}")
    print(f"⚠️ Altas: {results['summary']['high']}")
    print(f"🔶 Médias: {results['summary']['medium']}")
    print(f"🔷 Baixas: {results['summary']['low']}")
    print(f"📊 Score de risco: {results['summary']['risk_score']:.1f}/10.0")
    
    return results


async def demo_vulnerability_detection():
    """Demonstração de detecção de vulnerabilidades."""
    print("\n🚨 DEMONSTRAÇÃO: Detecção de Vulnerabilidades")
    print("=" * 50)
    
    # Criar agente
    agent = SecurityAgent()
    
    # Analisar arquitetura de exemplo
    print("🔍 Analisando arquitetura de exemplo...")
    results = await agent.analyze_architecture(
        input_path="examples/arquitetura_exemplo.yaml",
        detailed=True
    )
    
    # Mostrar vulnerabilidades encontradas
    vulnerabilities = results.get('vulnerabilities', [])
    if vulnerabilities:
        print(f"\n📋 Vulnerabilidades encontradas ({len(vulnerabilities)}):")
        print("-" * 40)
        
        for i, vuln in enumerate(vulnerabilities[:5], 1):  # Mostrar top 5
            print(f"{i}. [{vuln['level'].upper()}] {vuln['title']}")
            print(f"   Componente: {vuln['component']}")
            print(f"   Tipo: {vuln['type']}")
            print(f"   Recomendação: {vuln['recommendation']}")
            print()
    else:
        print("✅ Nenhuma vulnerabilidade encontrada!")
    
    return results


async def demo_architecture_validation():
    """Demonstração de validação de arquitetura."""
    print("\n✅ DEMONSTRAÇÃO: Validação de Arquitetura")
    print("=" * 50)
    
    # Criar agente
    agent = SecurityAgent()
    
    # Verificar status
    status = agent.get_status()
    print(f"📊 Status do agente: {status['status']}")
    print(f"🔧 Componentes: {', '.join(f'{k}: {v}' for k, v in status['components'].items())}")
    
    # Validar arquitetura de exemplo
    print("\n🔍 Validando arquitetura de exemplo...")
    try:
        results = await agent.analyze_architecture(
            input_path="examples/arquitetura_exemplo.yaml",
            detailed=False
        )
        
        architecture = results.get('architecture', {})
        print(f"✅ Arquitetura válida: {architecture.get('name', 'N/A')}")
        print(f"📊 Score de segurança: {architecture.get('security_score', 0):.1f}/10.0")
        print(f"🔗 Componentes: {len(architecture.get('components', []))}")
        print(f"🔌 Conexões: {len(architecture.get('connections', []))}")
        
    except Exception as e:
        print(f"❌ Erro na validação: {str(e)}")


async def demo_report_generation():
    """Demonstração de geração de relatórios."""
    print("\n📄 DEMONSTRAÇÃO: Geração de Relatórios")
    print("=" * 50)
    
    # Criar agente
    agent = SecurityAgent()
    
    # Gerar relatório detalhado
    print("📝 Gerando relatório detalhado...")
    results = await agent.analyze_architecture(
        input_path="examples/arquitetura_exemplo.yaml",
        output_path="relatorio_demo.html",
        detailed=True
    )
    
    print("✅ Relatório gerado com sucesso!")
    print(f"📁 Arquivo: relatorio_demo.html")
    print(f"📊 Vulnerabilidades: {results['summary']['total']}")
    print(f"🚨 Críticas: {results['summary']['critical']}")
    print(f"⚠️ Altas: {results['summary']['high']}")


async def main():
    """Função principal da demonstração."""
    print("🛡️ AGENTE DE SEGURANÇA - DEMONSTRAÇÃO")
    print("=" * 60)
    print("Este script demonstra as funcionalidades do agente de")
    print("detecção de vulnerabilidades em arquiteturas.")
    print()
    
    try:
        # Verificar se o arquivo de exemplo existe
        example_file = Path("examples/arquitetura_exemplo.yaml")
        if not example_file.exists():
            print("❌ Arquivo de exemplo não encontrado!")
            print("Execute o script a partir do diretório raiz do projeto.")
            return
        
        # Executar demonstrações
        await demo_basic_analysis()
        await demo_vulnerability_detection()
        await demo_architecture_validation()
        await demo_report_generation()
        
        print("\n🎉 DEMONSTRAÇÃO CONCLUÍDA COM SUCESSO!")
        print("=" * 60)
        print("Para usar o agente em seus próprios projetos:")
        print("1. Instale as dependências: pip install -r requirements.txt")
        print("2. Use o CLI: python -m src.cli.main analyze -i sua_arquitetura.yaml")
        print("3. Ou use a API: python -m src.cli.main serve")
        print()
        print("📚 Consulte o README.md para mais informações.")
        
    except Exception as e:
        print(f"\n❌ Erro durante a demonstração: {str(e)}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    # Executar demonstração
    asyncio.run(main())
