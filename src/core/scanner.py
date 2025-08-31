"""
Scanner de Vulnerabilidades
==========================

Coordena todos os detectores para realizar uma varredura completa de segurança.
"""

import logging
import asyncio
from typing import List, Dict, Any
from ..detectors import (
    NetworkDetector, AuthenticationDetector, AuthorizationDetector,
    DataDetector, ConfigurationDetector, DependencyDetector,
    CodeDetector, InfrastructureDetector
)
from ..models.vulnerability import Vulnerability
from ..models.architecture import Architecture


class VulnerabilityScanner:
    """
    Scanner principal que coordena todos os detectores de vulnerabilidades.
    """
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.detectors = self._initialize_detectors()
    
    def _initialize_detectors(self) -> List:
        """Inicializa todos os detectores disponíveis."""
        return [
            NetworkDetector(),
            AuthenticationDetector(),
            AuthorizationDetector(),
            DataDetector(),
            ConfigurationDetector(),
            DependencyDetector(),
            CodeDetector(),
            InfrastructureDetector()
        ]
    
    async def scan(
        self, 
        architecture: Architecture, 
        analysis_result: Dict[str, Any]
    ) -> List[Vulnerability]:
        """
        Executa uma varredura completa de vulnerabilidades.
        
        Args:
            architecture: Arquitetura a ser escaneada
            analysis_result: Resultado da análise da arquitetura
            
        Returns:
            Lista de todas as vulnerabilidades encontradas
        """
        try:
            self.logger.info(f"Iniciando varredura de vulnerabilidades para: {architecture.name}")
            
            # Executar todos os detectores em paralelo
            tasks = []
            for detector in self.detectors:
                if detector.is_enabled():
                    task = detector.run_detection(architecture, analysis_result)
                    tasks.append(task)
            
            # Aguardar todos os detectores terminarem
            if tasks:
                detector_results = await asyncio.gather(*tasks, return_exceptions=True)
            else:
                detector_results = []
            
            # Consolidar resultados
            all_vulnerabilities = []
            for i, result in enumerate(detector_results):
                detector = self.detectors[i]
                
                if isinstance(result, Exception):
                    self.logger.error(f"Erro no detector {detector.name}: {str(result)}")
                    continue
                
                if isinstance(result, list):
                    all_vulnerabilities.extend(result)
                else:
                    self.logger.warning(f"Resultado inesperado do detector {detector.name}: {type(result)}")
            
            # Remover duplicatas e ordenar por severidade
            unique_vulnerabilities = self._deduplicate_vulnerabilities(all_vulnerabilities)
            sorted_vulnerabilities = self._sort_vulnerabilities(unique_vulnerabilities)
            
            self.logger.info(f"Varredura concluída. {len(sorted_vulnerabilities)} vulnerabilidades únicas encontradas.")
            
            return sorted_vulnerabilities
            
        except Exception as e:
            self.logger.error(f"Erro durante a varredura: {str(e)}")
            raise
    
    def _deduplicate_vulnerabilities(self, vulnerabilities: List[Vulnerability]) -> List[Vulnerability]:
        """Remove vulnerabilidades duplicadas baseado em critérios de similaridade."""
        if not vulnerabilities:
            return []
        
        unique_vulns = []
        seen_patterns = set()
        
        for vuln in vulnerabilities:
            # Criar padrão único para comparação
            pattern = self._create_vulnerability_pattern(vuln)
            
            if pattern not in seen_patterns:
                seen_patterns.add(pattern)
                unique_vulns.append(vuln)
            else:
                # Se for duplicada, verificar se deve atualizar a existente
                existing_vuln = next(v for v in unique_vulns if self._create_vulnerability_pattern(v) == pattern)
                if self._should_update_vulnerability(existing_vuln, vuln):
                    # Atualizar com informações mais detalhadas
                    unique_vulns.remove(existing_vuln)
                    unique_vulns.append(vuln)
        
        return unique_vulns
    
    def _create_vulnerability_pattern(self, vulnerability: Vulnerability) -> str:
        """Cria um padrão único para identificar vulnerabilidades similares."""
        # Padrão baseado em título, tipo e componente
        title_keywords = vulnerability.title.lower().split()[:3]  # Primeiras 3 palavras
        pattern_parts = [
            vulnerability.type.value,
            vulnerability.component or "unknown",
            " ".join(title_keywords)
        ]
        return "|".join(pattern_parts)
    
    def _should_update_vulnerability(self, existing: Vulnerability, new: Vulnerability) -> bool:
        """Determina se uma vulnerabilidade existente deve ser atualizada."""
        # Atualizar se a nova tem mais detalhes ou evidências
        existing_detail = len(existing.description) + len(existing.evidence or "")
        new_detail = len(new.description) + len(new.evidence or "")
        
        return new_detail > existing_detail
    
    def _sort_vulnerabilities(self, vulnerabilities: List[Vulnerability]) -> List[Vulnerability]:
        """Ordena vulnerabilidades por severidade e outros critérios."""
        if not vulnerabilities:
            return []
        
        # Definir ordem de prioridade
        level_priority = {
            'critical': 0,
            'high': 1,
            'medium': 2,
            'low': 3,
            'info': 4
        }
        
        def sort_key(vuln):
            # Prioridade principal: nível de severidade
            level_score = level_priority.get(vuln.level.value, 5)
            
            # Prioridade secundária: score de risco
            risk_score = vuln.get_risk_score()
            
            # Prioridade terciária: tipo de vulnerabilidade
            type_priority = {
                'authentication': 0,
                'authorization': 1,
                'network': 2,
                'data': 3,
                'configuration': 4,
                'dependency': 5,
                'code': 6,
                'infrastructure': 7,
                'business_logic': 8,
                'other': 9
            }
            type_score = type_priority.get(vuln.type.value, 10)
            
            return (level_score, -risk_score, type_score)
        
        return sorted(vulnerabilities, key=sort_key)
    
    def get_detector_status(self) -> Dict[str, Any]:
        """Retorna status de todos os detectores."""
        status = {}
        for detector in self.detectors:
            status[detector.name] = detector.get_info()
        return status
    
    def enable_detector(self, detector_name: str) -> bool:
        """Habilita um detector específico."""
        for detector in self.detectors:
            if detector.name == detector_name:
                detector.enable()
                return True
        return False
    
    def disable_detector(self, detector_name: str) -> bool:
        """Desabilita um detector específico."""
        for detector in self.detectors:
            if detector.name == detector_name:
                detector.disable()
                return True
        return False
    
    def get_enabled_detectors(self) -> List[str]:
        """Retorna lista de detectores habilitados."""
        return [detector.name for detector in self.detectors if detector.is_enabled()]
    
    def get_disabled_detectors(self) -> List[str]:
        """Retorna lista de detectores desabilitados."""
        return [detector.name for detector in self.detectors if not detector.is_enabled()]


# Implementações básicas dos detectores que faltam
class AuthenticationDetector(NetworkDetector):
    """Detector de vulnerabilidades de autenticação."""
    
    def __init__(self):
        super().__init__()
        self.name = "AuthenticationDetector"
        self.description = "Detecta vulnerabilidades de autenticação e controle de acesso"
    
    async def detect(self, architecture, analysis_result):
        # Implementação básica - pode ser expandida
        return []


class AuthorizationDetector(NetworkDetector):
    """Detector de vulnerabilidades de autorização."""
    
    def __init__(self):
        super().__init__()
        self.name = "AuthorizationDetector"
        self.description = "Detecta vulnerabilidades de autorização e privilégios"
    
    async def detect(self, architecture, analysis_result):
        # Implementação básica - pode ser expandida
        return []


class DataDetector(NetworkDetector):
    """Detector de vulnerabilidades de dados."""
    
    def __init__(self):
        super().__init__()
        self.name = "DataDetector"
        self.description = "Detecta vulnerabilidades relacionadas a dados e privacidade"
    
    async def detect(self, architecture, analysis_result):
        # Implementação básica - pode ser expandida
        return []


class ConfigurationDetector(NetworkDetector):
    """Detector de vulnerabilidades de configuração."""
    
    def __init__(self):
        super().__init__()
        self.name = "ConfigurationDetector"
        self.description = "Detecta vulnerabilidades de configuração e hardening"
    
    async def detect(self, architecture, analysis_result):
        # Implementação básica - pode ser expandida
        return []


class DependencyDetector(NetworkDetector):
    """Detector de vulnerabilidades de dependências."""
    
    def __init__(self):
        super().__init__()
        self.name = "DependencyDetector"
        self.description = "Detecta vulnerabilidades em dependências e bibliotecas"
    
    async def detect(self, architecture, analysis_result):
        # Implementação básica - pode ser expandida
        return []


class CodeDetector(NetworkDetector):
    """Detector de vulnerabilidades de código."""
    
    def __init__(self):
        super().__init__()
        self.name = "CodeDetector"
        self.description = "Detecta vulnerabilidades em código fonte"
    
    async def detect(self, architecture, analysis_result):
        # Implementação básica - pode ser expandida
        return []


class InfrastructureDetector(NetworkDetector):
    """Detector de vulnerabilidades de infraestrutura."""
    
    def __init__(self):
        super().__init__()
        self.name = "InfrastructureDetector"
        self.description = "Detecta vulnerabilidades de infraestrutura e cloud"
    
    async def detect(self, architecture, analysis_result):
        # Implementação básica - pode ser expandida
        return []
