"""
Detectores de vulnerabilidades para o agente de segurança
"""

from .base_detector import BaseDetector
from .network_detector import NetworkDetector
from .image_detector import ImageArchitectureDetector
from .authentication_detector import AuthenticationDetector
from .authorization_detector import AuthorizationDetector
from .data_detector import DataDetector
from .configuration_detector import ConfigurationDetector
from .dependency_detector import DependencyDetector
from .code_detector import CodeDetector
from .infrastructure_detector import InfrastructureDetector

__all__ = [
    'BaseDetector',
    'NetworkDetector',
    'AuthenticationDetector',
    'AuthorizationDetector',
    'DataDetector',
    'ConfigurationDetector',
    'DependencyDetector',
    'CodeDetector',
    'InfrastructureDetector'
]
