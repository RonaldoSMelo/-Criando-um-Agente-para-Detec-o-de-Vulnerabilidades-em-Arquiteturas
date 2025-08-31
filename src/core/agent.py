"""
Agente Principal de Segurança
============================

Coordena todo o processo de análise de arquiteturas e detecção de vulnerabilidades.
"""

import asyncio
import logging
from typing import Dict, List, Optional, Any
from pathlib import Path
import yaml
import json

from .analyzer import ArchitectureAnalyzer
from .scanner import VulnerabilityScanner
from ..models.vulnerability import Vulnerability, VulnerabilityLevel
from ..models.architecture import Architecture
from ..utils.report_generator import ReportGenerator

logger = logging.getLogger(__name__)


class SecurityAgent:
    """
    Agente principal responsável por coordenar a análise de segurança.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Inicializa o agente de segurança.
        
        Args:
            config: Configuração opcional do agente
        """
        self.config = config or {}
        self.analyzer = ArchitectureAnalyzer()
        self.scanner = VulnerabilityScanner()
        self.report_generator = ReportGenerator()
        
        # Configurar logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        
    async def analyze_architecture(
        self, 
        input_path: str, 
        output_path: Optional[str] = None,
        detailed: bool = False
    ) -> Dict[str, Any]:
        """
        Analisa uma arquitetura e detecta vulnerabilidades.
        
        Args:
            input_path: Caminho para o arquivo ou diretório de entrada
            output_path: Caminho opcional para o arquivo de saída
            detailed: Se deve gerar relatório detalhado
            
        Returns:
            Dicionário com resultados da análise
        """
        try:
            logger.info(f"Iniciando análise de arquitetura: {input_path}")
            
            # 1. Carregar e analisar a arquitetura
            architecture = await self._load_architecture(input_path)
            if not architecture:
                raise ValueError(f"Não foi possível carregar a arquitetura de: {input_path}")
            
            # 2. Analisar a arquitetura
            analysis_result = await self.analyzer.analyze(architecture)
            
            # 3. Escanear vulnerabilidades
            vulnerabilities = await self.scanner.scan(architecture, analysis_result)
            
            # 4. Gerar relatório
            report = await self._generate_report(
                architecture, 
                analysis_result, 
                vulnerabilities, 
                detailed
            )
            
            # 5. Salvar relatório se especificado
            if output_path:
                await self._save_report(report, output_path)
            
            # 6. Retornar resultados
            results = {
                'architecture': architecture.dict(),
                'analysis': analysis_result,
                'vulnerabilities': [v.dict() for v in vulnerabilities],
                'summary': self._generate_summary(vulnerabilities),
                'report': report if detailed else None
            }
            
            logger.info(f"Análise concluída. {len(vulnerabilities)} vulnerabilidades encontradas.")
            return results
            
        except Exception as e:
            logger.error(f"Erro durante a análise: {str(e)}")
            raise
    
    async def _load_architecture(self, input_path: str) -> Optional[Architecture]:
        """
        Carrega a arquitetura do arquivo ou diretório especificado.
        
        Args:
            input_path: Caminho para o arquivo ou diretório
            
        Returns:
            Objeto Architecture ou None se falhar
        """
        path = Path(input_path)
        
        if path.is_file():
            return await self._load_from_file(path)
        elif path.is_dir():
            return await self._load_from_directory(path)
        else:
            raise ValueError(f"Caminho inválido: {input_path}")
    
    async def _load_from_file(self, file_path: Path) -> Optional[Architecture]:
        """Carrega arquitetura de um arquivo."""
        try:
            if file_path.suffix.lower() in ['.yaml', '.yml']:
                with open(file_path, 'r', encoding='utf-8') as f:
                    data = yaml.safe_load(f)
            elif file_path.suffix.lower() == '.json':
                with open(file_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
            else:
                # Tentar ler como texto e fazer parsing
                with open(file_path, 'r', encoding='utf-8') as f:
                    content = f.read()
                    data = self._parse_text_content(content)
            
            return Architecture(**data)
            
        except Exception as e:
            logger.error(f"Erro ao carregar arquivo {file_path}: {str(e)}")
            return None
    
    async def _load_from_directory(self, dir_path: Path) -> Optional[Architecture]:
        """Carrega arquitetura de um diretório."""
        try:
            # Procurar por arquivos de configuração
            config_files = list(dir_path.glob('*.yaml')) + list(dir_path.glob('*.yml')) + list(dir_path.glob('*.json'))
            
            if not config_files:
                # Se não houver arquivos de config, analisar estrutura do diretório
                return await self._analyze_directory_structure(dir_path)
            
            # Usar o primeiro arquivo de configuração encontrado
            return await self._load_from_file(config_files[0])
            
        except Exception as e:
            logger.error(f"Erro ao carregar diretório {dir_path}: {str(e)}")
            return None
    
    def _parse_text_content(self, content: str) -> Dict[str, Any]:
        """
        Faz parsing de conteúdo textual para extrair informações da arquitetura.
        
        Args:
            content: Conteúdo textual a ser analisado
            
        Returns:
            Dicionário com dados da arquitetura
        """
        # Implementação básica - pode ser expandida com NLP
        data = {
            'name': 'Arquitetura Detectada',
            'description': 'Arquitetura extraída de arquivo textual',
            'components': [],
            'connections': [],
            'metadata': {
                'source': 'text_file',
                'content_length': len(content)
            }
        }
        
        # Análise simples baseada em palavras-chave
        lines = content.split('\n')
        for line in lines:
            line = line.strip().lower()
            if any(keyword in line for keyword in ['database', 'db', 'mysql', 'postgres']):
                data['components'].append({
                    'name': 'Database',
                    'type': 'database',
                    'description': 'Banco de dados detectado'
                })
            elif any(keyword in line for keyword in ['api', 'rest', 'http']):
                data['components'].append({
                    'name': 'API',
                    'type': 'service',
                    'description': 'API REST detectada'
                })
            elif any(keyword in line for keyword in ['web', 'frontend', 'ui']):
                data['components'].append({
                    'name': 'Web Frontend',
                    'type': 'frontend',
                    'description': 'Interface web detectada'
                })
        
        return data
    
    async def _analyze_directory_structure(self, dir_path: Path) -> Architecture:
        """
        Analisa a estrutura de um diretório para inferir a arquitetura.
        
        Args:
            dir_path: Caminho do diretório
            
        Returns:
            Objeto Architecture inferido
        """
        components = []
        
        # Analisar estrutura de diretórios
        for item in dir_path.iterdir():
            if item.is_dir():
                if item.name.lower() in ['src', 'source', 'app']:
                    components.append({
                        'name': 'Source Code',
                        'type': 'code',
                        'description': f'Código fonte em {item.name}'
                    })
                elif item.name.lower() in ['config', 'conf']:
                    components.append({
                        'name': 'Configuration',
                        'type': 'config',
                        'description': f'Configurações em {item.name}'
                    })
                elif item.name.lower() in ['docs', 'documentation']:
                    components.append({
                        'name': 'Documentation',
                        'type': 'docs',
                        'description': f'Documentação em {item.name}'
                    })
        
        return Architecture(
            name=f"Arquitetura de {dir_path.name}",
            description=f"Arquitetura inferida da estrutura do diretório {dir_path.name}",
            components=components,
            connections=[],
            metadata={
                'source': 'directory_analysis',
                'path': str(dir_path)
            }
        )
    
    async def _generate_report(
        self, 
        architecture: Architecture, 
        analysis: Dict[str, Any], 
        vulnerabilities: List[Vulnerability], 
        detailed: bool
    ) -> str:
        """Gera relatório de análise."""
        return await self.report_generator.generate(
            architecture, analysis, vulnerabilities, detailed
        )
    
    async def _save_report(self, report: str, output_path: str) -> None:
        """Salva o relatório em arquivo."""
        try:
            output_file = Path(output_path)
            output_file.parent.mkdir(parents=True, exist_ok=True)
            
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(report)
            
            logger.info(f"Relatório salvo em: {output_path}")
            
        except Exception as e:
            logger.error(f"Erro ao salvar relatório: {str(e)}")
            raise
    
    def _generate_summary(self, vulnerabilities: List[Vulnerability]) -> Dict[str, Any]:
        """Gera resumo das vulnerabilidades encontradas."""
        critical = [v for v in vulnerabilities if v.level == VulnerabilityLevel.CRITICAL]
        high = [v for v in vulnerabilities if v.level == VulnerabilityLevel.HIGH]
        medium = [v for v in vulnerabilities if v.level == VulnerabilityLevel.MEDIUM]
        low = [v for v in vulnerabilities if v.level == VulnerabilityLevel.LOW]
        
        return {
            'total': len(vulnerabilities),
            'critical': len(critical),
            'high': len(high),
            'medium': len(medium),
            'low': len(low),
            'risk_score': self._calculate_risk_score(vulnerabilities)
        }
    
    def _calculate_risk_score(self, vulnerabilities: List[Vulnerability]) -> float:
        """Calcula score de risco baseado nas vulnerabilidades."""
        if not vulnerabilities:
            return 0.0
        
        score = 0.0
        for vuln in vulnerabilities:
            if vuln.level == VulnerabilityLevel.CRITICAL:
                score += 10.0
            elif vuln.level == VulnerabilityLevel.HIGH:
                score += 7.5
            elif vuln.level == VulnerabilityLevel.MEDIUM:
                score += 5.0
            elif vuln.level == VulnerabilityLevel.LOW:
                score += 2.5
        
        return min(score / len(vulnerabilities), 10.0)
    
    def get_status(self) -> Dict[str, Any]:
        """Retorna status atual do agente."""
        return {
            'version': '1.0.0',
            'status': 'ready',
            'config': self.config,
            'components': {
                'analyzer': 'ready',
                'scanner': 'ready',
                'report_generator': 'ready'
            }
        }
