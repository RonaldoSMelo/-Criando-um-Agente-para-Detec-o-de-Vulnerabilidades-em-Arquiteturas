"""
Classe base para detectores de vulnerabilidades
"""

import logging
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from uuid import uuid4

from ..models.vulnerability import Vulnerability, VulnerabilityLevel, VulnerabilityType
from ..models.architecture import Architecture, Component, Connection


class BaseDetector(ABC):
    """
    Classe base abstrata para todos os detectores de vulnerabilidades.
    """
    
    def __init__(self, name: str, description: str):
        """
        Inicializa o detector base.
        
        Args:
            name: Nome do detector
            description: Descrição do detector
        """
        self.name = name
        self.description = description
        self.logger = logging.getLogger(f"detector.{name}")
        self.enabled = True
        
    @abstractmethod
    async def detect(
        self, 
        architecture: Architecture, 
        analysis_result: Dict[str, Any]
    ) -> List[Vulnerability]:
        """
        Detecta vulnerabilidades na arquitetura.
        
        Args:
            architecture: Arquitetura a ser analisada
            analysis_result: Resultado da análise da arquitetura
            
        Returns:
            Lista de vulnerabilidades encontradas
        """
        pass
    
    def create_vulnerability(
        self,
        title: str,
        description: str,
        level: VulnerabilityLevel,
        vuln_type: VulnerabilityType,
        component: Optional[str] = None,
        **kwargs
    ) -> Vulnerability:
        """
        Cria uma nova vulnerabilidade com metadados padrão.
        
        Args:
            title: Título da vulnerabilidade
            description: Descrição da vulnerabilidade
            level: Nível de severidade
            vuln_type: Tipo da vulnerabilidade
            component: Componente afetado
            **kwargs: Campos adicionais
            
        Returns:
            Objeto Vulnerability criado
        """
        vuln_id = f"{self.name}_{uuid4().hex[:8]}"
        
        return Vulnerability(
            id=vuln_id,
            title=title,
            description=description,
            level=level,
            type=vuln_type,
            component=component,
            recommendation=self._get_default_recommendation(level, vuln_type),
            impact=self._get_default_impact(level),
            likelihood=self._get_default_likelihood(level),
            tags=[self.name, vuln_type.value],
            **kwargs
        )
    
    def _get_default_recommendation(
        self, 
        level: VulnerabilityLevel, 
        vuln_type: VulnerabilityType
    ) -> str:
        """Retorna recomendação padrão baseada no nível e tipo."""
        base_recommendations = {
            VulnerabilityType.NETWORK: "Implementar controles de rede apropriados",
            VulnerabilityType.AUTHENTICATION: "Implementar autenticação robusta",
            VulnerabilityType.AUTHORIZATION: "Implementar controle de acesso adequado",
            VulnerabilityType.DATA: "Implementar proteção de dados",
            VulnerabilityType.CONFIGURATION: "Revisar e corrigir configurações",
            VulnerabilityType.DEPENDENCY: "Atualizar dependências vulneráveis",
            VulnerabilityType.CODE: "Revisar e corrigir código vulnerável",
            VulnerabilityType.INFRASTRUCTURE: "Revisar infraestrutura de segurança",
            VulnerabilityType.BUSINESS_LOGIC: "Revisar lógica de negócio",
            VulnerabilityType.OTHER: "Investigar e corrigir vulnerabilidade"
        }
        
        recommendation = base_recommendations.get(vuln_type, "Investigar e corrigir")
        
        if level == VulnerabilityLevel.CRITICAL:
            recommendation += " - URGENTE: Corrigir imediatamente"
        elif level == VulnerabilityLevel.HIGH:
            recommendation += " - ALTA PRIORIDADE: Corrigir o mais breve possível"
        elif level == VulnerabilityLevel.MEDIUM:
            recommendation += " - Corrigir em breve"
        elif level == VulnerabilityLevel.LOW:
            recommendation += " - Corrigir quando possível"
        
        return recommendation
    
    def _get_default_impact(self, level: VulnerabilityLevel) -> str:
        """Retorna impacto padrão baseado no nível."""
        impacts = {
            VulnerabilityLevel.CRITICAL: "Comprometimento total do sistema",
            VulnerabilityLevel.HIGH: "Comprometimento significativo do sistema",
            VulnerabilityLevel.MEDIUM: "Comprometimento moderado do sistema",
            VulnerabilityLevel.LOW: "Comprometimento limitado do sistema",
            VulnerabilityLevel.INFO: "Informação de segurança"
        }
        return impacts.get(level, "Impacto desconhecido")
    
    def _get_default_likelihood(self, level: VulnerabilityLevel) -> str:
        """Retorna probabilidade padrão baseada no nível."""
        likelihoods = {
            VulnerabilityLevel.CRITICAL: "Muito alta - fácil de explorar",
            VulnerabilityLevel.HIGH: "Alta - relativamente fácil de explorar",
            VulnerabilityLevel.MEDIUM: "Média - requer algum esforço para explorar",
            VulnerabilityLevel.LOW: "Baixa - difícil de explorar",
            VulnerabilityLevel.INFO: "N/A - apenas informativo"
        }
        return likelihoods.get(level, "Probabilidade desconhecida")
    
    def is_enabled(self) -> bool:
        """Verifica se o detector está habilitado."""
        return self.enabled
    
    def enable(self) -> None:
        """Habilita o detector."""
        self.enabled = True
        self.logger.info(f"Detector {self.name} habilitado")
    
    def disable(self) -> None:
        """Desabilita o detector."""
        self.enabled = False
        self.logger.info(f"Detector {self.name} desabilitado")
    
    def get_info(self) -> Dict[str, Any]:
        """Retorna informações sobre o detector."""
        return {
            'name': self.name,
            'description': self.description,
            'enabled': self.enabled,
            'type': self.__class__.__name__
        }
    
    def log_detection(self, vulnerability: Vulnerability) -> None:
        """Registra a detecção de uma vulnerabilidade."""
        self.logger.info(
            f"Vulnerabilidade detectada: {vulnerability.title} "
            f"({vulnerability.level}) em {vulnerability.component or 'N/A'}"
        )
    
    def log_summary(self, vulnerabilities: List[Vulnerability]) -> None:
        """Registra resumo das detecções."""
        if vulnerabilities:
            levels = {}
            for vuln in vulnerabilities:
                level = vuln.level.value
                levels[level] = levels.get(level, 0) + 1
            
            self.logger.info(
                f"Detector {self.name} encontrou {len(vulnerabilities)} vulnerabilidades: {levels}"
            )
        else:
            self.logger.info(f"Detector {self.name} não encontrou vulnerabilidades")
    
    async def run_detection(
        self, 
        architecture: Architecture, 
        analysis_result: Dict[str, Any]
    ) -> List[Vulnerability]:
        """
        Executa a detecção se o detector estiver habilitado.
        
        Args:
            architecture: Arquitetura a ser analisada
            analysis_result: Resultado da análise
            
        Returns:
            Lista de vulnerabilidades encontradas
        """
        if not self.is_enabled():
            self.logger.debug(f"Detector {self.name} está desabilitado")
            return []
        
        try:
            self.logger.debug(f"Iniciando detecção com {self.name}")
            vulnerabilities = await self.detect(architecture, analysis_result)
            
            # Registrar cada vulnerabilidade encontrada
            for vuln in vulnerabilities:
                self.log_detection(vuln)
            
            # Registrar resumo
            self.log_summary(vulnerabilities)
            
            return vulnerabilities
            
        except Exception as e:
            self.logger.error(f"Erro durante detecção com {self.name}: {str(e)}")
            return []
