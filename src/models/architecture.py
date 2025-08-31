"""
Modelos de dados para arquiteturas de sistemas
"""

from typing import Dict, List, Optional, Any, Set
from pydantic import BaseModel, Field, validator
from enum import Enum


class ComponentType(str, Enum):
    """Tipos de componentes de arquitetura."""
    FRONTEND = "frontend"
    BACKEND = "backend"
    DATABASE = "database"
    CACHE = "cache"
    LOAD_BALANCER = "load_balancer"
    API_GATEWAY = "api_gateway"
    MESSAGE_QUEUE = "message_queue"
    SEARCH_ENGINE = "search_engine"
    FILE_STORAGE = "file_storage"
    CDN = "cdn"
    FIREWALL = "firewall"
    IDENTITY_PROVIDER = "identity_provider"
    MONITORING = "monitoring"
    LOGGING = "logging"
    SERVICE = "service"
    MICROSERVICE = "microservice"
    CONTAINER = "container"
    VIRTUAL_MACHINE = "virtual_machine"
    FUNCTION = "function"
    OTHER = "other"


class TechnologyStack(str, Enum):
    """Tecnologias comuns em arquiteturas."""
    # Frontend
    REACT = "react"
    ANGULAR = "angular"
    VUE = "vue"
    HTML_CSS_JS = "html_css_js"
    
    # Backend
    NODEJS = "nodejs"
    PYTHON = "python"
    JAVA = "java"
    DOTNET = "dotnet"
    GO = "go"
    RUBY = "ruby"
    PHP = "php"
    
    # Databases
    MYSQL = "mysql"
    POSTGRESQL = "postgresql"
    MONGODB = "mongodb"
    REDIS = "redis"
    ELASTICSEARCH = "elasticsearch"
    
    # Cloud
    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    DOCKER = "docker"
    KUBERNETES = "kubernetes"
    
    # Other
    NGINX = "nginx"
    APACHE = "apache"
    RABBITMQ = "rabbitmq"
    KAFKA = "kafka"
    UNKNOWN = "unknown"


class SecurityLevel(str, Enum):
    """Níveis de segurança dos componentes."""
    PUBLIC = "public"
    INTERNAL = "internal"
    PRIVATE = "private"
    RESTRICTED = "restricted"
    UNKNOWN = "unknown"


class Component(BaseModel):
    """
    Modelo de um componente de arquitetura.
    """
    
    id: str = Field(..., description="Identificador único do componente")
    name: str = Field(..., description="Nome do componente")
    type: ComponentType = Field(..., description="Tipo do componente")
    description: Optional[str] = Field(None, description="Descrição do componente")
    
    # Tecnologia e implementação
    technology: Optional[TechnologyStack] = Field(None, description="Tecnologia utilizada")
    version: Optional[str] = Field(None, description="Versão da tecnologia")
    language: Optional[str] = Field(None, description="Linguagem de programação")
    
    # Localização e deploy
    host: Optional[str] = Field(None, description="Host ou endereço do componente")
    port: Optional[int] = Field(None, description="Porta do componente")
    url: Optional[str] = Field(None, description="URL do componente")
    environment: Optional[str] = Field(None, description="Ambiente (dev, staging, prod)")
    
    # Segurança
    security_level: SecurityLevel = Field(SecurityLevel.UNKNOWN, description="Nível de segurança")
    authentication_required: bool = Field(False, description="Se requer autenticação")
    encryption_enabled: bool = Field(False, description="Se criptografia está habilitada")
    ssl_tls_enabled: bool = Field(False, description="Se SSL/TLS está habilitado")
    
    # Configurações
    config: Dict[str, Any] = Field(default_factory=dict, description="Configurações do componente")
    dependencies: List[str] = Field(default_factory=list, description="IDs dos componentes dependentes")
    
    # Metadados
    tags: List[str] = Field(default_factory=list, description="Tags para categorização")
    created_at: Optional[str] = Field(None, description="Data de criação")
    updated_at: Optional[str] = Field(None, description="Data de atualização")
    
    # Campos customizados
    custom_fields: Dict[str, Any] = Field(default_factory=dict, description="Campos customizados")
    
    class Config:
        """Configuração do modelo Pydantic."""
        use_enum_values = True
    
    def get_endpoint(self) -> Optional[str]:
        """
        Retorna o endpoint do componente se disponível.
        
        Returns:
            String com endpoint ou None
        """
        if self.url:
            return self.url
        elif self.host and self.port:
            protocol = "https" if self.ssl_tls_enabled else "http"
            return f"{protocol}://{self.host}:{self.port}"
        return None
    
    def is_external(self) -> bool:
        """
        Verifica se o componente é externo.
        
        Returns:
            True se for externo
        """
        if not self.host:
            return False
        
        internal_hosts = [
            'localhost', '127.0.0.1', '0.0.0.0',
            'internal', 'local', 'dev', 'staging'
        ]
        
        return not any(internal in self.host.lower() for internal in internal_hosts)
    
    def get_security_score(self) -> float:
        """
        Calcula score de segurança do componente.
        
        Returns:
            Score de 0.0 a 10.0
        """
        score = 5.0  # Score base
        
        # Ajustar baseado no nível de segurança
        security_scores = {
            SecurityLevel.PUBLIC: 2.0,
            SecurityLevel.INTERNAL: 5.0,
            SecurityLevel.PRIVATE: 8.0,
            SecurityLevel.RESTRICTED: 9.0
        }
        score = security_scores.get(self.security_level, score)
        
        # Ajustar baseado em configurações de segurança
        if self.authentication_required:
            score += 1.0
        if self.encryption_enabled:
            score += 1.0
        if self.ssl_tls_enabled:
            score += 1.0
        
        # Penalizar componentes externos
        if self.is_external():
            score -= 1.0
        
        return max(0.0, min(score, 10.0))


class ConnectionType(str, Enum):
    """Tipos de conexões entre componentes."""
    HTTP = "http"
    HTTPS = "https"
    TCP = "tcp"
    UDP = "udp"
    DATABASE = "database"
    MESSAGE_QUEUE = "message_queue"
    FILE_SYSTEM = "file_system"
    SSH = "ssh"
    FTP = "ftp"
    WEBSOCKET = "websocket"
    GRPC = "grpc"
    OTHER = "other"


class Connection(BaseModel):
    """
    Modelo de uma conexão entre componentes.
    """
    
    id: str = Field(..., description="Identificador único da conexão")
    source_id: str = Field(..., description="ID do componente de origem")
    target_id: str = Field(..., description="ID do componente de destino")
    type: ConnectionType = Field(..., description="Tipo da conexão")
    
    # Características da conexão
    protocol: Optional[str] = Field(None, description="Protocolo utilizado")
    port: Optional[int] = Field(None, description="Porta da conexão")
    encrypted: bool = Field(False, description="Se a conexão é criptografada")
    authenticated: bool = Field(False, description="Se a conexão requer autenticação")
    
    # Configurações
    timeout: Optional[int] = Field(None, description="Timeout da conexão em segundos")
    retry_policy: Optional[str] = Field(None, description="Política de retry")
    
    # Metadados
    description: Optional[str] = Field(None, description="Descrição da conexão")
    tags: List[str] = Field(default_factory=list, description="Tags para categorização")
    
    # Campos customizados
    custom_fields: Dict[str, Any] = Field(default_factory=dict, description="Campos customizados")
    
    class Config:
        """Configuração do modelo Pydantic."""
        use_enum_values = True
    
    def get_security_score(self) -> float:
        """
        Calcula score de segurança da conexão.
        
        Returns:
            Score de 0.0 a 10.0
        """
        score = 5.0  # Score base
        
        # Ajustar baseado no tipo de conexão
        if self.type in [ConnectionType.HTTPS, ConnectionType.SSH]:
            score += 2.0
        elif self.type == ConnectionType.HTTP:
            score -= 1.0
        
        # Ajustar baseado em configurações de segurança
        if self.encrypted:
            score += 2.0
        if self.authenticated:
            score += 1.0
        
        return max(0.0, min(score, 10.0))


class Architecture(BaseModel):
    """
    Modelo de uma arquitetura de sistema.
    """
    
    id: str = Field(..., description="Identificador único da arquitetura")
    name: str = Field(..., description="Nome da arquitetura")
    description: Optional[str] = Field(None, description="Descrição da arquitetura")
    version: Optional[str] = Field(None, description="Versão da arquitetura")
    
    # Componentes e conexões
    components: List[Component] = Field(default_factory=list, description="Lista de componentes")
    connections: List[Connection] = Field(default_factory=list, description="Lista de conexões")
    
    # Metadados
    tags: List[str] = Field(default_factory=list, description="Tags para categorização")
    created_at: Optional[str] = Field(None, description="Data de criação")
    updated_at: Optional[str] = Field(None, description="Data de atualização")
    author: Optional[str] = Field(None, description="Autor da arquitetura")
    
    # Configurações
    config: Dict[str, Any] = Field(default_factory=dict, description="Configurações da arquitetura")
    
    # Campos customizados
    custom_fields: Dict[str, Any] = Field(default_factory=dict, description="Campos customizados")
    
    @validator('components')
    def validate_components(cls, v):
        """Valida que os componentes têm IDs únicos."""
        ids = [comp.id for comp in v]
        if len(ids) != len(set(ids)):
            raise ValueError("Componentes devem ter IDs únicos")
        return v
    
    @validator('connections')
    def validate_connections(cls, v, values):
        """Valida que as conexões referenciam componentes existentes."""
        if 'components' not in values:
            return v
        
        component_ids = {comp.id for comp in values['components']}
        
        for conn in v:
            if conn.source_id not in component_ids:
                raise ValueError(f"Conexão {conn.id} referencia componente inexistente: {conn.source_id}")
            if conn.target_id not in component_ids:
                raise ValueError(f"Conexão {conn.id} referencia componente inexistente: {conn.target_id}")
        
        return v
    
    def get_component_by_id(self, component_id: str) -> Optional[Component]:
        """
        Busca um componente pelo ID.
        
        Args:
            component_id: ID do componente
            
        Returns:
            Componente encontrado ou None
        """
        for component in self.components:
            if component.id == component_id:
                return component
        return None
    
    def get_connections_for_component(self, component_id: str) -> List[Connection]:
        """
        Retorna todas as conexões de um componente.
        
        Args:
            component_id: ID do componente
            
        Returns:
            Lista de conexões
        """
        connections = []
        for conn in self.connections:
            if conn.source_id == component_id or conn.target_id == component_id:
                connections.append(conn)
        return connections
    
    def get_dependent_components(self, component_id: str) -> List[Component]:
        """
        Retorna componentes que dependem do componente especificado.
        
        Args:
            component_id: ID do componente
            
        Returns:
            Lista de componentes dependentes
        """
        dependent_ids = set()
        for conn in self.connections:
            if conn.target_id == component_id:
                dependent_ids.add(conn.source_id)
        
        return [comp for comp in self.components if comp.id in dependent_ids]
    
    def get_component_dependencies(self, component_id: str) -> List[Component]:
        """
        Retorna componentes dos quais o componente especificado depende.
        
        Args:
            component_id: ID do componente
            
        Returns:
            Lista de dependências
        """
        dependency_ids = set()
        for conn in self.connections:
            if conn.source_id == component_id:
                dependency_ids.add(conn.target_id)
        
        return [comp for comp in self.components if comp.id in dependency_ids]
    
    def get_security_score(self) -> float:
        """
        Calcula score de segurança geral da arquitetura.
        
        Returns:
            Score de 0.0 a 10.0
        """
        if not self.components:
            return 0.0
        
        # Calcular score médio dos componentes
        component_scores = [comp.get_security_score() for comp in self.components]
        avg_component_score = sum(component_scores) / len(component_scores)
        
        # Calcular score médio das conexões
        if self.connections:
            connection_scores = [conn.get_security_score() for conn in self.connections]
            avg_connection_score = sum(connection_scores) / len(connection_scores)
        else:
            avg_connection_score = 5.0
        
        # Score final é a média ponderada
        return (avg_component_score * 0.7 + avg_connection_score * 0.3)
    
    def get_external_components(self) -> List[Component]:
        """
        Retorna componentes externos.
        
        Returns:
            Lista de componentes externos
        """
        return [comp for comp in self.components if comp.is_external()]
    
    def get_critical_components(self) -> List[Component]:
        """
        Retorna componentes críticos (com muitas dependências).
        
        Returns:
            Lista de componentes críticos
        """
        critical_components = []
        
        for component in self.components:
            dependencies = self.get_component_dependencies(component.id)
            dependents = self.get_dependent_components(component.id)
            
            # Componente é crítico se tem muitas dependências ou dependentes
            if len(dependencies) > 3 or len(dependents) > 3:
                critical_components.append(component)
        
        return critical_components
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Converte para dicionário incluindo score de segurança.
        
        Returns:
            Dicionário com dados da arquitetura
        """
        data = self.dict()
        data['security_score'] = self.get_security_score()
        data['external_components_count'] = len(self.get_external_components())
        data['critical_components_count'] = len(self.get_critical_components())
        return data
