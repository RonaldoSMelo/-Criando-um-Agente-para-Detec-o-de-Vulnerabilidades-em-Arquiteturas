"""
Modelos de dados para o agente de detecção de vulnerabilidades
"""

from .vulnerability import Vulnerability, VulnerabilityLevel, VulnerabilityType
from .architecture import Architecture, Component, Connection
from .analysis import AnalysisResult

__all__ = [
    'Vulnerability', 
    'VulnerabilityLevel', 
    'VulnerabilityType',
    'Architecture',
    'Component',
    'Connection',
    'AnalysisResult'
]
