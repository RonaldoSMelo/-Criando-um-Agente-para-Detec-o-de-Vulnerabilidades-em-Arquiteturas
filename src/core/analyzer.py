"""
Analisador de Arquiteturas
==========================

Analisa arquiteturas de sistemas para extrair informações relevantes para segurança.
"""

import logging
from typing import Dict, List, Any, Optional
from ..models.architecture import Architecture, Component, Connection, ComponentType, SecurityLevel


class ArchitectureAnalyzer:
    """
    Analisa arquiteturas de sistemas para identificar características de segurança.
    """
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
    
    async def analyze(self, architecture: Architecture) -> Dict[str, Any]:
        """
        Analisa uma arquitetura e retorna informações relevantes.
        
        Args:
            architecture: Arquitetura a ser analisada
            
        Returns:
            Dicionário com resultados da análise
        """
        try:
            self.logger.info(f"Iniciando análise da arquitetura: {architecture.name}")
            
            analysis_result = {
                'architecture_info': self._analyze_architecture_info(architecture),
                'security_analysis': self._analyze_security(architecture),
                'network_analysis': self._analyze_network(architecture),
                'component_analysis': self._analyze_components(architecture),
                'connection_analysis': self._analyze_connections(architecture),
                'risk_assessment': self._assess_risks(architecture),
                'recommendations': self._generate_recommendations(architecture)
            }
            
            self.logger.info("Análise da arquitetura concluída")
            return analysis_result
            
        except Exception as e:
            self.logger.error(f"Erro durante análise da arquitetura: {str(e)}")
            raise
    
    def _analyze_architecture_info(self, architecture: Architecture) -> Dict[str, Any]:
        """Analisa informações gerais da arquitetura."""
        return {
            'name': architecture.name,
            'description': architecture.description,
            'version': architecture.version,
            'author': architecture.author,
            'created_at': architecture.created_at,
            'total_components': len(architecture.components),
            'total_connections': len(architecture.connections),
            'tags': architecture.tags,
            'config': architecture.config
        }
    
    def _analyze_security(self, architecture: Architecture) -> Dict[str, Any]:
        """Analisa aspectos de segurança da arquitetura."""
        security_info = {
            'overall_score': architecture.get_security_score(),
            'external_components': len(architecture.get_external_components()),
            'critical_components': len(architecture.get_critical_components()),
            'authentication_coverage': 0,
            'encryption_coverage': 0,
            'ssl_tls_coverage': 0,
            'security_levels': {},
            'vulnerable_patterns': []
        }
        
        # Analisar cobertura de segurança
        if architecture.components:
            auth_enabled = sum(1 for c in architecture.components if c.authentication_required)
            encryption_enabled = sum(1 for c in architecture.components if c.encryption_enabled)
            ssl_enabled = sum(1 for c in architecture.components if c.ssl_tls_enabled)
            
            security_info['authentication_coverage'] = auth_enabled / len(architecture.components)
            security_info['encryption_coverage'] = encryption_enabled / len(architecture.components)
            security_info['ssl_tls_coverage'] = ssl_enabled / len(architecture.components)
        
        # Analisar níveis de segurança
        for component in architecture.components:
            level = component.security_level.value
            security_info['security_levels'][level] = security_info['security_levels'].get(level, 0) + 1
        
        # Identificar padrões vulneráveis
        security_info['vulnerable_patterns'] = self._identify_vulnerable_patterns(architecture)
        
        return security_info
    
    def _analyze_network(self, architecture: Architecture) -> Dict[str, Any]:
        """Analisa aspectos de rede da arquitetura."""
        network_info = {
            'external_endpoints': [],
            'internal_endpoints': [],
            'exposed_ports': [],
            'protocols_used': set(),
            'network_segments': [],
            'load_balancers': [],
            'firewalls': []
        }
        
        for component in architecture.components:
            if component.is_external():
                network_info['external_endpoints'].append({
                    'name': component.name,
                    'host': component.host,
                    'port': component.port,
                    'url': component.url,
                    'security_level': component.security_level.value
                })
            else:
                network_info['internal_endpoints'].append({
                    'name': component.name,
                    'host': component.host,
                    'port': component.port,
                    'security_level': component.security_level.value
                })
            
            if component.port:
                network_info['exposed_ports'].append(component.port)
            
            if component.type.value in ['load_balancer', 'firewall']:
                network_info[f'{component.type.value}s'].append(component.name)
        
        for connection in architecture.connections:
            if connection.protocol:
                network_info['protocols_used'].add(connection.protocol)
        
        # Converter set para list para serialização
        network_info['protocols_used'] = list(network_info['protocols_used'])
        
        return network_info
    
    def _analyze_components(self, architecture: Architecture) -> Dict[str, Any]:
        """Analisa componentes da arquitetura."""
        component_info = {
            'by_type': {},
            'by_technology': {},
            'by_environment': {},
            'by_security_level': {},
            'dependencies': {},
            'critical_paths': []
        }
        
        # Agrupar por tipo
        for component in architecture.components:
            comp_type = component.type.value
            if comp_type not in component_info['by_type']:
                component_info['by_type'][comp_type] = []
            component_info['by_type'][comp_type].append(component.name)
        
        # Agrupar por tecnologia
        for component in architecture.components:
            if component.technology:
                tech = component.technology.value
                if tech not in component_info['by_technology']:
                    component_info['by_technology'][tech] = []
                component_info['by_technology'][tech].append(component.name)
        
        # Agrupar por ambiente
        for component in architecture.components:
            env = component.environment or 'unknown'
            if env not in component_info['by_environment']:
                component_info['by_environment'][env] = []
            component_info['by_environment'][env].append(component.name)
        
        # Agrupar por nível de segurança
        for component in architecture.components:
            level = component.security_level.value
            if level not in component_info['by_security_level']:
                component_info['by_security_level'][level] = []
            component_info['by_security_level'][level].append(component.name)
        
        # Analisar dependências
        for component in architecture.components:
            dependencies = architecture.get_component_dependencies(component.id)
            dependents = architecture.get_dependent_components(component.id)
            
            component_info['dependencies'][component.name] = {
                'dependencies': [dep.name for dep in dependencies],
                'dependents': [dep.name for dep in dependents],
                'dependency_count': len(dependencies),
                'dependent_count': len(dependents)
            }
        
        # Identificar caminhos críticos
        component_info['critical_paths'] = self._identify_critical_paths(architecture)
        
        return component_info
    
    def _analyze_connections(self, architecture: Architecture) -> Dict[str, Any]:
        """Analisa conexões da arquitetura."""
        connection_info = {
            'by_type': {},
            'by_protocol': {},
            'encrypted_count': 0,
            'authenticated_count': 0,
            'external_connections': [],
            'internal_connections': [],
            'connection_matrix': {}
        }
        
        # Contar por tipo
        for connection in architecture.connections:
            conn_type = connection.type.value
            connection_info['by_type'][conn_type] = connection_info['by_type'].get(conn_type, 0) + 1
        
        # Contar por protocolo
        for connection in architecture.connections:
            if connection.protocol:
                protocol = connection.protocol
                connection_info['by_protocol'][protocol] = connection_info['by_protocol'].get(protocol, 0) + 1
        
        # Contar conexões seguras
        connection_info['encrypted_count'] = sum(1 for c in architecture.connections if c.encrypted)
        connection_info['authenticated_count'] = sum(1 for c in architecture.connections if c.authenticated)
        
        # Separar conexões externas e internas
        for connection in architecture.connections:
            source_comp = architecture.get_component_by_id(connection.source_id)
            target_comp = architecture.get_component_by_id(connection.target_id)
            
            if source_comp and target_comp:
                if source_comp.is_external() or target_comp.is_external():
                    connection_info['external_connections'].append({
                        'source': source_comp.name,
                        'target': target_comp.name,
                        'type': connection.type.value,
                        'encrypted': connection.encrypted,
                        'authenticated': connection.authenticated
                    })
                else:
                    connection_info['internal_connections'].append({
                        'source': source_comp.name,
                        'target': target_comp.name,
                        'type': connection.type.value,
                        'encrypted': connection.encrypted,
                        'authenticated': connection.authenticated
                    })
        
        # Criar matriz de conexões
        for component in architecture.components:
            connection_info['connection_matrix'][component.name] = {}
            for other_comp in architecture.components:
                if component.id != other_comp.id:
                    connections = [
                        c for c in architecture.connections
                        if (c.source_id == component.id and c.target_id == other_comp.id) or
                           (c.source_id == other_comp.id and c.target_id == component.id)
                    ]
                    connection_info['connection_matrix'][component.name][other_comp.name] = len(connections)
        
        return connection_info
    
    def _assess_risks(self, architecture: Architecture) -> Dict[str, Any]:
        """Avalia riscos da arquitetura."""
        risk_assessment = {
            'overall_risk': 'LOW',
            'risk_factors': [],
            'high_risk_components': [],
            'security_gaps': [],
            'compliance_issues': []
        }
        
        # Calcular risco geral
        security_score = architecture.get_security_score()
        if security_score >= 8.0:
            risk_assessment['overall_risk'] = 'LOW'
        elif security_score >= 6.0:
            risk_assessment['overall_risk'] = 'MEDIUM'
        elif security_score >= 4.0:
            risk_assessment['overall_risk'] = 'HIGH'
        else:
            risk_assessment['overall_risk'] = 'CRITICAL'
        
        # Identificar fatores de risco
        external_components = architecture.get_external_components()
        if external_components:
            risk_assessment['risk_factors'].append({
                'factor': 'Componentes externos',
                'description': f'{len(external_components)} componentes expostos à internet',
                'risk_level': 'HIGH'
            })
        
        # Componentes sem autenticação
        unauthenticated = [c for c in architecture.components if not c.authentication_required]
        if unauthenticated:
            risk_assessment['risk_factors'].append({
                'factor': 'Falta de autenticação',
                'description': f'{len(unauthenticated)} componentes sem autenticação',
                'risk_level': 'MEDIUM'
            })
        
        # Conexões não criptografadas
        unencrypted = [c for c in architecture.connections if not c.encrypted]
        if unencrypted:
            risk_assessment['risk_factors'].append({
                'factor': 'Conexões não criptografadas',
                'description': f'{len(unencrypted)} conexões sem criptografia',
                'risk_level': 'MEDIUM'
            })
        
        # Componentes de alto risco
        for component in architecture.components:
            if component.security_level == SecurityLevel.PUBLIC and component.is_external():
                risk_assessment['high_risk_components'].append({
                    'name': component.name,
                    'risk': 'Exposição pública sem autenticação',
                    'recommendation': 'Implementar autenticação e restrições de acesso'
                })
        
        return risk_assessment
    
    def _generate_recommendations(self, architecture: Architecture) -> List[Dict[str, str]]:
        """Gera recomendações de segurança."""
        recommendations = []
        
        # Verificar componentes externos
        external_components = architecture.get_external_components()
        if external_components:
            recommendations.append({
                'category': 'Segurança de Rede',
                'priority': 'HIGH',
                'title': 'Implementar firewall de aplicação',
                'description': 'Proteger componentes expostos à internet',
                'action': 'Configurar WAF e regras de firewall'
            })
        
        # Verificar autenticação
        unauthenticated = [c for c in architecture.components if not c.authentication_required]
        if unauthenticated:
            recommendations.append({
                'category': 'Autenticação',
                'priority': 'MEDIUM',
                'title': 'Implementar autenticação obrigatória',
                'description': 'Componentes sem autenticação identificados',
                'action': 'Configurar autenticação para todos os componentes críticos'
            })
        
        # Verificar criptografia
        unencrypted = [c for c in architecture.connections if not c.encrypted]
        if unencrypted:
            recommendations.append({
                'category': 'Criptografia',
                'priority': 'MEDIUM',
                'title': 'Implementar criptografia de conexões',
                'description': 'Conexões não criptografadas identificadas',
                'action': 'Configurar SSL/TLS para todas as conexões'
            })
        
        # Verificar monitoramento
        monitoring_components = [c for c in architecture.components if 'monitoring' in c.type.value or 'logging' in c.type.value]
        if not monitoring_components:
            recommendations.append({
                'category': 'Monitoramento',
                'priority': 'MEDIUM',
                'title': 'Implementar sistema de monitoramento',
                'description': 'Falta de monitoramento de segurança',
                'action': 'Configurar SIEM e alertas de segurança'
            })
        
        return recommendations
    
    def _identify_vulnerable_patterns(self, architecture: Architecture) -> List[str]:
        """Identifica padrões vulneráveis na arquitetura."""
        patterns = []
        
        # Padrão: Componente externo sem autenticação
        for component in architecture.components:
            if component.is_external() and not component.authentication_required:
                patterns.append(f"Componente externo sem autenticação: {component.name}")
        
        # Padrão: Conexão HTTP não criptografada
        for connection in architecture.connections:
            if connection.type.value == 'http' and not connection.encrypted:
                patterns.append(f"Conexão HTTP não criptografada: {connection.id}")
        
        # Padrão: Banco de dados exposto
        for component in architecture.components:
            if component.type.value == 'database' and component.is_external():
                patterns.append(f"Banco de dados exposto externamente: {component.name}")
        
        return patterns
    
    def _identify_critical_paths(self, architecture: Architecture) -> List[List[str]]:
        """Identifica caminhos críticos na arquitetura."""
        critical_paths = []
        
        # Encontrar componentes com muitas dependências
        for component in architecture.components:
            dependencies = architecture.get_component_dependencies(component.id)
            dependents = architecture.get_dependent_components(component.id)
            
            if len(dependencies) > 2 or len(dependents) > 2:
                path = [dep.name for dep in dependencies] + [component.name] + [dep.name for dep in dependents]
                critical_paths.append(path)
        
        return critical_paths
