"""
Gerador de Relatórios
=====================

Gera relatórios de segurança em diferentes formatos.
"""

import logging
from typing import Dict, List, Any
from datetime import datetime
from ..models.vulnerability import Vulnerability, VulnerabilityLevel
from ..models.architecture import Architecture


class ReportGenerator:
    """
    Gera relatórios de análise de segurança em diferentes formatos.
    """
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
    
    async def generate(
        self, 
        architecture: Architecture, 
        analysis_result: Dict[str, Any], 
        vulnerabilities: List[Vulnerability], 
        detailed: bool = False
    ) -> str:
        """
        Gera relatório de análise de segurança.
        
        Args:
            architecture: Arquitetura analisada
            analysis_result: Resultado da análise
            vulnerabilities: Lista de vulnerabilidades encontradas
            detailed: Se deve gerar relatório detalhado
            
        Returns:
            Relatório em formato HTML
        """
        try:
            self.logger.info("Gerando relatório de segurança")
            
            if detailed:
                return self._generate_detailed_html_report(architecture, analysis_result, vulnerabilities)
            else:
                return self._generate_summary_html_report(architecture, analysis_result, vulnerabilities)
                
        except Exception as e:
            self.logger.error(f"Erro ao gerar relatório: {str(e)}")
            return self._generate_error_report(str(e))
    
    def _generate_detailed_html_report(
        self, 
        architecture: Architecture, 
        analysis_result: Dict[str, Any], 
        vulnerabilities: List[Vulnerability]
    ) -> str:
        """Gera relatório HTML detalhado."""
        html = f"""
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Relatório de Segurança - {architecture.name}</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background-color: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 0 20px rgba(0,0,0,0.1);
        }}
        .header {{
            text-align: center;
            border-bottom: 3px solid #2c3e50;
            padding-bottom: 20px;
            margin-bottom: 30px;
        }}
        .header h1 {{
            color: #2c3e50;
            margin: 0;
            font-size: 2.5em;
        }}
        .header .subtitle {{
            color: #7f8c8d;
            font-size: 1.2em;
            margin-top: 10px;
        }}
        .summary {{
            background-color: #ecf0f1;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 30px;
        }}
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-top: 20px;
        }}
        .summary-item {{
            text-align: center;
            padding: 15px;
            background-color: white;
            border-radius: 8px;
            box-shadow: 0 2px 5px rgba(0,0,0,0.1);
        }}
        .summary-item .number {{
            font-size: 2em;
            font-weight: bold;
            color: #2c3e50;
        }}
        .summary-item .label {{
            color: #7f8c8d;
            margin-top: 5px;
        }}
        .critical {{ color: #e74c3c; }}
        .high {{ color: #e67e22; }}
        .medium {{ color: #f39c12; }}
        .low {{ color: #27ae60; }}
        .info {{ color: #3498db; }}
        .vulnerabilities {{
            margin-bottom: 30px;
        }}
        .vulnerability {{
            background-color: white;
            border-left: 5px solid #e74c3c;
            padding: 20px;
            margin-bottom: 20px;
            border-radius: 0 8px 8px 0;
            box-shadow: 0 2px 5px rgba(0,0,0,0.1);
        }}
        .vulnerability.critical {{ border-left-color: #e74c3c; }}
        .vulnerability.high {{ border-left-color: #e67e22; }}
        .vulnerability.medium {{ border-left-color: #f39c12; }}
        .vulnerability.low {{ border-left-color: #27ae60; }}
        .vulnerability.info {{ border-left-color: #3498db; }}
        .vulnerability-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
        }}
        .vulnerability-title {{
            font-size: 1.3em;
            font-weight: bold;
            color: #2c3e50;
        }}
        .vulnerability-level {{
            padding: 5px 15px;
            border-radius: 20px;
            color: white;
            font-weight: bold;
            text-transform: uppercase;
            font-size: 0.9em;
        }}
        .vulnerability-level.critical {{ background-color: #e74c3c; }}
        .vulnerability-level.high {{ background-color: #e67e22; }}
        .vulnerability-level.medium {{ background-color: #f39c12; }}
        .vulnerability-level.low {{ background-color: #27ae60; }}
        .vulnerability-level.info {{ background-color: #3498db; }}
        .vulnerability-details {{
            margin-bottom: 15px;
        }}
        .vulnerability-details p {{
            margin: 5px 0;
            color: #34495e;
        }}
        .vulnerability-details strong {{
            color: #2c3e50;
        }}
        .recommendations {{
            background-color: #f8f9fa;
            padding: 15px;
            border-radius: 8px;
            border-left: 4px solid #3498db;
        }}
        .recommendations h4 {{
            margin: 0 0 10px 0;
            color: #2c3e50;
        }}
        .recommendations ul {{
            margin: 0;
            padding-left: 20px;
        }}
        .recommendations li {{
            margin: 5px 0;
            color: #34495e;
        }}
        .architecture-info {{
            background-color: #ecf0f1;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 30px;
        }}
        .architecture-info h3 {{
            margin: 0 0 15px 0;
            color: #2c3e50;
        }}
        .architecture-info p {{
            margin: 5px 0;
            color: #34495e;
        }}
        .footer {{
            text-align: center;
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #ecf0f1;
            color: #7f8c8d;
        }}
        .risk-score {{
            font-size: 3em;
            font-weight: bold;
            text-align: center;
            margin: 20px 0;
        }}
        .risk-score.low {{ color: #27ae60; }}
        .risk-score.medium {{ color: #f39c12; }}
        .risk-score.high {{ color: #e67e22; }}
        .risk-score.critical {{ color: #e74c3c; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Relatório de Segurança</h1>
            <div class="subtitle">{architecture.name}</div>
            <div class="subtitle">Gerado em {datetime.now().strftime('%d/%m/%Y às %H:%M')}</div>
        </div>
        
        <div class="summary">
            <h2>📊 Resumo Executivo</h2>
            <div class="summary-grid">
                <div class="summary-item">
                    <div class="number">{len(vulnerabilities)}</div>
                    <div class="label">Total de Vulnerabilidades</div>
                </div>
                <div class="summary-item">
                    <div class="number critical">{len([v for v in vulnerabilities if v.level == VulnerabilityLevel.CRITICAL])}</div>
                    <div class="label">Críticas</div>
                </div>
                <div class="summary-item">
                    <div class="number high">{len([v for v in vulnerabilities if v.level == VulnerabilityLevel.HIGH])}</div>
                    <div class="label">Altas</div>
                </div>
                <div class="summary-item">
                    <div class="number medium">{len([v for v in vulnerabilities if v.level == VulnerabilityLevel.MEDIUM])}</div>
                    <div class="label">Médias</div>
                </div>
                <div class="summary-item">
                    <div class="number low">{len([v for v in vulnerabilities if v.level == VulnerabilityLevel.LOW])}</div>
                    <div class="label">Baixas</div>
                </div>
            </div>
            
            <div class="risk-score {self._get_risk_class(analysis_result.get('summary', {}).get('risk_score', 0))}">
                {analysis_result.get('summary', {}).get('risk_score', 0):.1f}/10.0
            </div>
            <p style="text-align: center; margin: 0; color: #7f8c8d;">
                Score de Risco Geral
            </p>
        </div>
        
        <div class="architecture-info">
            <h3>🏗️ Informações da Arquitetura</h3>
            <p><strong>Nome:</strong> {architecture.name}</p>
            <p><strong>Descrição:</strong> {architecture.description or 'N/A'}</p>
            <p><strong>Versão:</strong> {architecture.version or 'N/A'}</p>
            <p><strong>Autor:</strong> {architecture.author or 'N/A'}</p>
            <p><strong>Componentes:</strong> {len(architecture.components)}</p>
            <p><strong>Conexões:</strong> {len(architecture.connections)}</p>
            <p><strong>Score de Segurança:</strong> {architecture.get_security_score():.1f}/10.0</p>
        </div>
        
        <div class="vulnerabilities">
            <h2>🚨 Vulnerabilidades Detalhadas</h2>
            {self._generate_vulnerabilities_html(vulnerabilities)}
        </div>
        
        <div class="footer">
            <p>Relatório gerado automaticamente pelo Agente de Segurança</p>
            <p>Versão 1.0.0 | {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}</p>
        </div>
    </div>
</body>
</html>
        """
        return html
    
    def _generate_summary_html_report(
        self, 
        architecture: Architecture, 
        analysis_result: Dict[str, Any], 
        vulnerabilities: List[Vulnerability]
    ) -> str:
        """Gera relatório HTML resumido."""
        html = f"""
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Resumo de Segurança - {architecture.name}</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .container {{
            max-width: 800px;
            margin: 0 auto;
            background-color: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 0 20px rgba(0,0,0,0.1);
        }}
        .header {{
            text-align: center;
            border-bottom: 3px solid #2c3e50;
            padding-bottom: 20px;
            margin-bottom: 30px;
        }}
        .header h1 {{
            color: #2c3e50;
            margin: 0;
        }}
        .summary {{
            background-color: #ecf0f1;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 30px;
        }}
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin-top: 20px;
        }}
        .summary-item {{
            text-align: center;
            padding: 10px;
            background-color: white;
            border-radius: 8px;
        }}
        .summary-item .number {{
            font-size: 1.5em;
            font-weight: bold;
            color: #2c3e50;
        }}
        .critical {{ color: #e74c3c; }}
        .high {{ color: #e67e22; }}
        .medium {{ color: #f39c12; }}
        .low {{ color: #27ae60; }}
        .footer {{
            text-align: center;
            margin-top: 30px;
            padding-top: 20px;
            border-top: 1px solid #ecf0f1;
            color: #7f8c8d;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Resumo de Segurança</h1>
            <p>{architecture.name}</p>
        </div>
        
        <div class="summary">
            <h2>📊 Resumo</h2>
            <div class="summary-grid">
                <div class="summary-item">
                    <div class="number">{len(vulnerabilities)}</div>
                    <div>Total</div>
                </div>
                <div class="summary-item">
                    <div class="number critical">{len([v for v in vulnerabilities if v.level == VulnerabilityLevel.CRITICAL])}</div>
                    <div>Críticas</div>
                </div>
                <div class="summary-item">
                    <div class="number high">{len([v for v in vulnerabilities if v.level == VulnerabilityLevel.HIGH])}</div>
                    <div>Altas</div>
                </div>
                <div class="summary-item">
                    <div class="number medium">{len([v for v in vulnerabilities if v.level == VulnerabilityLevel.MEDIUM])}</div>
                    <div>Médias</div>
                </div>
                <div class="summary-item">
                    <div class="number low">{len([v for v in vulnerabilities if v.level == VulnerabilityLevel.LOW])}</div>
                    <div>Baixas</div>
                </div>
            </div>
            
            <p><strong>Score de Risco:</strong> {analysis_result.get('summary', {}).get('risk_score', 0):.1f}/10.0</p>
        </div>
        
        <div class="footer">
            <p>Relatório gerado em {datetime.now().strftime('%d/%m/%Y às %H:%M')}</p>
        </div>
    </div>
</body>
</html>
        """
        return html
    
    def _generate_vulnerabilities_html(self, vulnerabilities: List[Vulnerability]) -> str:
        """Gera HTML para lista de vulnerabilidades."""
        if not vulnerabilities:
            return '<p>✅ Nenhuma vulnerabilidade encontrada!</p>'
        
        html_parts = []
        for vuln in vulnerabilities:
            level_class = vuln.level.value
            level_color = {
                'critical': '#e74c3c',
                'high': '#e67e22',
                'medium': '#f39c12',
                'low': '#27ae60',
                'info': '#3498db'
            }.get(level_class, '#7f8c8d')
            
            html_parts.append(f"""
            <div class="vulnerability {level_class}">
                <div class="vulnerability-header">
                    <div class="vulnerability-title">{vuln.title}</div>
                    <div class="vulnerability-level {level_class}" style="background-color: {level_color}">
                        {vuln.level.value.upper()}
                    </div>
                </div>
                
                <div class="vulnerability-details">
                    <p><strong>Descrição:</strong> {vuln.description}</p>
                    <p><strong>Componente:</strong> {vuln.component or 'N/A'}</p>
                    <p><strong>Tipo:</strong> {vuln.type.value}</p>
                    <p><strong>Impacto:</strong> {vuln.impact}</p>
                    <p><strong>Probabilidade:</strong> {vuln.likelihood}</p>
                    {f'<p><strong>Evidências:</strong> {vuln.evidence}</p>' if vuln.evidence else ''}
                </div>
                
                <div class="recommendations">
                    <h4>💡 Recomendações</h4>
                    <p><strong>Principal:</strong> {vuln.recommendation}</p>
                    {self._generate_remediation_steps_html(vuln)}
                </div>
            </div>
            """)
        
        return '\n'.join(html_parts)
    
    def _generate_remediation_steps_html(self, vulnerability: Vulnerability) -> str:
        """Gera HTML para passos de correção."""
        if not vulnerability.remediation_steps:
            return ''
        
        steps_html = '<ul>'
        for step in vulnerability.remediation_steps:
            steps_html += f'<li>{step}</li>'
        steps_html += '</ul>'
        
        return steps_html
    
    def _get_risk_class(self, risk_score: float) -> str:
        """Retorna classe CSS para o score de risco."""
        if risk_score >= 8.0:
            return 'critical'
        elif risk_score >= 6.0:
            return 'high'
        elif risk_score >= 4.0:
            return 'medium'
        else:
            return 'low'
    
    def _generate_error_report(self, error_message: str) -> str:
        """Gera relatório de erro."""
        return f"""
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <title>Erro no Relatório</title>
    <style>
        body {{ font-family: Arial, sans-serif; padding: 20px; }}
        .error {{ color: red; background-color: #ffe6e6; padding: 20px; border-radius: 5px; }}
    </style>
</head>
<body>
    <h1>❌ Erro ao Gerar Relatório</h1>
    <div class="error">
        <p><strong>Erro:</strong> {error_message}</p>
        <p>Por favor, verifique os logs para mais detalhes.</p>
    </div>
</body>
</html>
        """
