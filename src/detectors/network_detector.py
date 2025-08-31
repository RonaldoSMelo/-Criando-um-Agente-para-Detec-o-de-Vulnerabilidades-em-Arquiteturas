"""
Detector de vulnerabilidades de rede
"""

from typing import List, Dict, Any
from ..detectors.base_detector import BaseDetector
from ..models.vulnerability import Vulnerability, VulnerabilityLevel, VulnerabilityType
from ..models.architecture import Architecture, Component, Connection, ConnectionType


class NetworkDetector(BaseDetector):
    """
    Detecta vulnerabilidades relacionadas à rede e conectividade.
    """
    
    def __init__(self):
        super().__init__(
            name="NetworkDetector",
            description="Detecta vulnerabilidades de rede, exposição de portas e configurações inseguras"
        )
    
    async def detect(
        self, 
        architecture: Architecture, 
        analysis_result: Dict[str, Any]
    ) -> List[Vulnerability]:
        """
        Detecta vulnerabilidades de rede na arquitetura.
        
        Args:
            architecture: Arquitetura a ser analisada
            analysis_result: Resultado da análise
            
        Returns:
            Lista de vulnerabilidades encontradas
        """
        vulnerabilities = []
        
        # Verificar componentes expostos na internet
        vulnerabilities.extend(self._check_external_exposure(architecture))
        
        # Verificar conexões HTTP não criptografadas
        vulnerabilities.extend(self._check_unencrypted_connections(architecture))
        
        # Verificar portas padrão inseguras
        vulnerabilities.extend(self._check_default_ports(architecture))
        
        # Verificar falta de firewall
        vulnerabilities.extend(self._check_missing_firewall(architecture))
        
        # Verificar componentes com muitas conexões de entrada
        vulnerabilities.extend(self._check_connection_flood(architecture))
        
        return vulnerabilities
    
    def _check_external_exposure(self, architecture: Architecture) -> List[Vulnerability]:
        """Verifica componentes expostos na internet."""
        vulnerabilities = []
        
        for component in architecture.components:
            if component.is_external():
                # Verificar se componente externo tem autenticação
                if not component.authentication_required:
                    vulnerabilities.append(
                        self.create_vulnerability(
                            title="Componente externo sem autenticação",
                            description=f"O componente '{component.name}' está exposto na internet sem autenticação obrigatória",
                            level=VulnerabilityLevel.HIGH,
                            vuln_type=VulnerabilityType.NETWORK,
                            component=component.name,
                            evidence=f"Host: {component.host}, URL: {component.url or 'N/A'}",
                            business_impact="Acesso não autorizado ao sistema",
                            remediation_steps=[
                                "Implementar autenticação obrigatória",
                                "Configurar firewall para restringir acesso",
                                "Implementar rate limiting",
                                "Monitorar tentativas de acesso"
                            ]
                        )
                    )
                
                # Verificar se componente externo não tem SSL/TLS
                if not component.ssl_tls_enabled:
                    vulnerabilities.append(
                        self.create_vulnerability(
                            title="Componente externo sem SSL/TLS",
                            description=f"O componente '{component.name}' está exposto na internet sem criptografia SSL/TLS",
                            level=VulnerabilityLevel.MEDIUM,
                            vuln_type=VulnerabilityType.NETWORK,
                            component=component.name,
                            evidence=f"Host: {component.host}, SSL/TLS: {component.ssl_tls_enabled}",
                            business_impact="Dados transmitidos em texto plano",
                            remediation_steps=[
                                "Configurar certificado SSL/TLS válido",
                                "Forçar redirecionamento HTTPS",
                                "Implementar HSTS",
                                "Verificar configuração de criptografia"
                            ]
                        )
                    )
        
        return vulnerabilities
    
    def _check_unencrypted_connections(self, architecture: Architecture) -> List[Vulnerability]:
        """Verifica conexões HTTP não criptografadas."""
        vulnerabilities = []
        
        for connection in architecture.connections:
            if connection.type == ConnectionType.HTTP:
                # Verificar se é conexão externa
                source_comp = architecture.get_component_by_id(connection.source_id)
                target_comp = architecture.get_component_by_id(connection.target_id)
                
                if source_comp and target_comp:
                    if source_comp.is_external() or target_comp.is_external():
                        vulnerabilities.append(
                            self.create_vulnerability(
                                title="Conexão HTTP externa não criptografada",
                                description=f"Conexão HTTP entre '{source_comp.name}' e '{target_comp.name}' não é criptografada",
                                level=VulnerabilityLevel.HIGH,
                                vuln_type=VulnerabilityType.NETWORK,
                                component=f"{source_comp.name} -> {target_comp.name}",
                                evidence=f"Tipo: {connection.type}, Criptografada: {connection.encrypted}",
                                business_impact="Interceptação de dados sensíveis",
                                remediation_steps=[
                                    "Converter conexão para HTTPS",
                                    "Verificar certificados SSL/TLS",
                                    "Implementar verificação de certificados",
                                    "Configurar HSTS se aplicável"
                                ]
                            )
                        )
        
        return vulnerabilities
    
    def _check_default_ports(self, architecture: Architecture) -> List[Vulnerability]:
        """Verifica uso de portas padrão inseguras."""
        vulnerabilities = []
        
        # Portas padrão conhecidas e seus riscos
        risky_ports = {
            22: ("SSH", VulnerabilityLevel.MEDIUM),
            21: ("FTP", VulnerabilityLevel.HIGH),
            23: ("Telnet", VulnerabilityLevel.CRITICAL),
            25: ("SMTP", VulnerabilityLevel.MEDIUM),
            80: ("HTTP", VulnerabilityLevel.MEDIUM),
            110: ("POP3", VulnerabilityLevel.MEDIUM),
            143: ("IMAP", VulnerabilityLevel.MEDIUM),
            389: ("LDAP", VulnerabilityLevel.MEDIUM),
            1433: ("SQL Server", VulnerabilityLevel.MEDIUM),
            3306: ("MySQL", VulnerabilityLevel.MEDIUM),
            5432: ("PostgreSQL", VulnerabilityLevel.MEDIUM),
            27017: ("MongoDB", VulnerabilityLevel.MEDIUM),
            6379: ("Redis", VulnerabilityLevel.MEDIUM),
            9200: ("Elasticsearch", VulnerabilityLevel.MEDIUM)
        }
        
        for component in architecture.components:
            if component.port and component.port in risky_ports:
                service_name, risk_level = risky_ports[component.port]
                
                # Ajustar nível baseado no contexto
                if component.is_external():
                    risk_level = VulnerabilityLevel.HIGH
                
                vulnerabilities.append(
                    self.create_vulnerability(
                        title=f"Porta padrão {component.port} ({service_name}) em uso",
                        description=f"O componente '{component.name}' está usando a porta padrão {component.port} para {service_name}",
                        level=risk_level,
                        vuln_type=VulnerabilityType.NETWORK,
                        component=component.name,
                        evidence=f"Porta: {component.port}, Serviço: {service_name}, Host: {component.host or 'N/A'}",
                        business_impact="Facilita ataques de enumeração e exploração",
                        remediation_steps=[
                            "Alterar para porta não padrão",
                            "Configurar firewall para restringir acesso",
                            "Implementar monitoramento de portas",
                            "Documentar mapeamento de portas"
                        ]
                    )
                )
        
        return vulnerabilities
    
    def _check_missing_firewall(self, architecture: Architecture) -> List[Vulnerability]:
        """Verifica se há firewall na arquitetura."""
        vulnerabilities = []
        
        # Verificar se existe componente de firewall
        has_firewall = any(
            comp.type.value in ['firewall', 'load_balancer'] 
            for comp in architecture.components
        )
        
        if not has_firewall:
            # Verificar se há componentes externos
            external_components = architecture.get_external_components()
            
            if external_components:
                vulnerabilities.append(
                    self.create_vulnerability(
                        title="Falta de firewall ou controle de acesso",
                        description="A arquitetura não possui firewall ou controle de acesso de rede",
                        level=VulnerabilityLevel.HIGH,
                        vuln_type=VulnerabilityType.NETWORK,
                        component="Arquitetura",
                        evidence=f"Componentes externos: {len(external_components)}, Firewall: Não encontrado",
                        business_impact="Exposição direta de componentes à internet",
                        remediation_steps=[
                            "Implementar firewall de rede",
                            "Configurar regras de acesso restritivas",
                            "Implementar segmentação de rede",
                            "Configurar monitoramento de tráfego"
                        ]
                    )
                )
        
        return vulnerabilities
    
    def _check_connection_flood(self, architecture: Architecture) -> List[Vulnerability]:
        """Verifica componentes com muitas conexões de entrada."""
        vulnerabilities = []
        
        for component in architecture.components:
            # Contar conexões de entrada (onde este componente é o destino)
            incoming_connections = [
                conn for conn in architecture.connections 
                if conn.target_id == component.id
            ]
            
            if len(incoming_connections) > 5:  # Limite configurável
                vulnerabilities.append(
                    self.create_vulnerability(
                        title="Componente com muitas conexões de entrada",
                        description=f"O componente '{component.name}' possui {len(incoming_connections)} conexões de entrada",
                        level=VulnerabilityLevel.MEDIUM,
                        vuln_type=VulnerabilityType.NETWORK,
                        component=component.name,
                        evidence=f"Conexões de entrada: {len(incoming_connections)}",
                        business_impact="Aumenta superfície de ataque e complexidade",
                        remediation_steps=[
                            "Revisar necessidade de todas as conexões",
                            "Implementar API Gateway se aplicável",
                            "Configurar rate limiting",
                            "Implementar monitoramento de conexões"
                        ]
                    )
                )
        
        return vulnerabilities
