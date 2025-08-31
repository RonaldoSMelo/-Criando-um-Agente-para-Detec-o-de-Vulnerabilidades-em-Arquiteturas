#!/usr/bin/env python3
"""
Teste Simples do Agente de Segurança
====================================

Este script testa as funcionalidades básicas do agente.
"""

import sys
from pathlib import Path

# Adicionar o diretório src ao path
sys.path.insert(0, str(Path(__file__).parent / "src"))

def test_imports():
    """Testa se todos os módulos podem ser importados."""
    print("🧪 Testando importações...")
    
    try:
        from src.core.agent import SecurityAgent
        print("✅ SecurityAgent importado com sucesso")
        
        from src.models.vulnerability import Vulnerability, VulnerabilityLevel
        print("✅ Modelos de vulnerabilidade importados com sucesso")
        
        from src.models.architecture import Architecture, Component
        print("✅ Modelos de arquitetura importados com sucesso")
        
        from src.detectors.network_detector import NetworkDetector
        print("✅ NetworkDetector importado com sucesso")
        
        print("✅ Todas as importações funcionaram!")
        return True
        
    except Exception as e:
        print(f"❌ Erro na importação: {str(e)}")
        return False


def test_models():
    """Testa a criação de modelos básicos."""
    print("\n🏗️ Testando modelos...")
    
    try:
        from src.models.vulnerability import Vulnerability, VulnerabilityLevel, VulnerabilityType
        from src.models.architecture import Architecture, Component, ComponentType, TechnologyStack, SecurityLevel
        
        # Criar componente de teste
        component = Component(
            id="test-component",
            name="Componente de Teste",
            type=ComponentType.FRONTEND,
            technology=TechnologyStack.REACT,
            security_level=SecurityLevel.PUBLIC
        )
        print("✅ Componente criado com sucesso")
        
        # Criar vulnerabilidade de teste
        vulnerability = Vulnerability(
            id="test-vuln",
            title="Vulnerabilidade de Teste",
            description="Descrição de teste",
            level=VulnerabilityLevel.MEDIUM,
            type=VulnerabilityType.NETWORK,
            impact="Impacto de teste",
            likelihood="Probabilidade de teste",
            recommendation="Recomendação de teste"
        )
        print("✅ Vulnerabilidade criada com sucesso")
        
        # Criar arquitetura de teste
        architecture = Architecture(
            id="test-arch",
            name="Arquitetura de Teste",
            description="Descrição de teste",
            components=[component],
            connections=[]
        )
        print("✅ Arquitetura criada com sucesso")
        
        print("✅ Todos os modelos funcionaram!")
        return True
        
    except Exception as e:
        print(f"❌ Erro nos modelos: {str(e)}")
        return False


def test_detector():
    """Testa o detector de rede."""
    print("\n🔍 Testando detector...")
    
    try:
        from src.detectors.network_detector import NetworkDetector
        from src.models.architecture import Architecture, Component, ComponentType, TechnologyStack, SecurityLevel
        
        # Criar arquitetura de teste com vulnerabilidades
        vulnerable_component = Component(
            id="vuln-component",
            name="Componente Vulnerável",
            type=ComponentType.FRONTEND,
            technology=TechnologyStack.NGINX,
            host="public.exemplo.com",
            port=80,
            security_level=SecurityLevel.PUBLIC,
            authentication_required=False,
            encryption_enabled=False,
            ssl_tls_enabled=False
        )
        
        architecture = Architecture(
            id="test-vuln-arch",
            name="Arquitetura com Vulnerabilidades",
            description="Arquitetura para testar detecção",
            components=[vulnerable_component],
            connections=[]
        )
        
        # Criar detector
        detector = NetworkDetector()
        print("✅ Detector criado com sucesso")
        
        # Testar detecção
        import asyncio
        
        async def test_detection():
            vulnerabilities = await detector.detect(architecture, {})
            print(f"✅ Detecção funcionou: {len(vulnerabilities)} vulnerabilidades encontradas")
            return vulnerabilities
        
        vulnerabilities = asyncio.run(test_detection())
        
        if vulnerabilities:
            print("✅ Vulnerabilidades detectadas:")
            for vuln in vulnerabilities[:3]:  # Mostrar primeiras 3
                print(f"  - {vuln.title} ({vuln.level.value})")
        
        print("✅ Detector funcionou corretamente!")
        return True
        
    except Exception as e:
        print(f"❌ Erro no detector: {str(e)}")
        import traceback
        traceback.print_exc()
        return False


def main():
    """Função principal de teste."""
    print("🛡️ TESTE DO AGENTE DE SEGURANÇA")
    print("=" * 50)
    
    tests = [
        ("Importações", test_imports),
        ("Modelos", test_models),
        ("Detector", test_detector)
    ]
    
    passed = 0
    total = len(tests)
    
    for test_name, test_func in tests:
        print(f"\n🔧 Executando: {test_name}")
        if test_func():
            passed += 1
        else:
            print(f"❌ Teste '{test_name}' falhou!")
    
    print("\n" + "=" * 50)
    print(f"📊 RESULTADO: {passed}/{total} testes passaram")
    
    if passed == total:
        print("🎉 Todos os testes passaram! O projeto está funcionando.")
        print("\n💡 Para usar o agente:")
        print("1. Execute: python demo.py")
        print("2. Ou use o CLI: python -m src.cli.main analyze -i examples/arquitetura_exemplo.yaml")
    else:
        print("⚠️ Alguns testes falharam. Verifique os erros acima.")
        return 1
    
    return 0


if __name__ == "__main__":
    sys.exit(main())
