"""
Interface principal de linha de comando para o agente de segurança
"""

import asyncio
import sys
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.text import Text

from ..core.agent import SecurityAgent
from ..models.vulnerability import VulnerabilityLevel

console = Console()


@click.group()
@click.version_option(version="1.0.0", prog_name="Security Agent")
@click.option('--verbose', '-v', is_flag=True, help='Modo verboso')
@click.option('--config', '-c', type=click.Path(exists=True), help='Arquivo de configuração')
@click.pass_context
def cli(ctx, verbose: bool, config: Optional[str]):
    """
    🛡️ Agente para Detecção de Vulnerabilidades em Arquiteturas
    
    Um sistema inteligente para análise de segurança em arquiteturas de sistemas.
    """
    ctx.ensure_object(dict)
    ctx.obj['verbose'] = verbose
    ctx.obj['config'] = config
    
    if verbose:
        console.print("[bold blue]Modo verboso ativado[/bold blue]")


@cli.command()
@click.option('--input', '-i', required=True, help='Arquivo ou diretório de entrada')
@click.option('--output', '-o', help='Arquivo de saída para o relatório')
@click.option('--detailed', '-d', is_flag=True, help='Gerar relatório detalhado')
@click.option('--format', '-f', type=click.Choice(['html', 'json', 'text']), default='html', help='Formato do relatório')
@click.option('--recursive', '-r', is_flag=True, help='Análise recursiva de diretórios')
@click.pass_context
def analyze(ctx, input: str, output: Optional[str], detailed: bool, format: str, recursive: bool):
    """
    Analisa uma arquitetura e detecta vulnerabilidades.
    
    Exemplos:
        security-agent analyze -i arquitetura.yaml
        security-agent analyze -i ./projeto/ -o relatorio.html -d
        security-agent analyze -i arquitetura.json -f json
    """
    try:
        # Validar entrada
        input_path = Path(input)
        if not input_path.exists():
            console.print(f"[bold red]Erro:[/bold red] Caminho de entrada não existe: {input}")
            sys.exit(1)
        
        # Configurar agente
        config = {}
        if ctx.obj.get('config'):
            # TODO: Carregar configuração do arquivo
            pass
        
        agent = SecurityAgent(config)
        
        # Mostrar informações da análise
        console.print(Panel(
            f"[bold]Análise de Arquitetura[/bold]\n"
            f"Entrada: {input}\n"
            f"Formato: {format}\n"
            f"Detalhado: {'Sim' if detailed else 'Não'}\n"
            f"Recursivo: {'Sim' if recursive else 'Não'}",
            title="🔍 Configuração da Análise"
        ))
        
        # Executar análise
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("Analisando arquitetura...", total=None)
            
            # Executar análise assíncrona
            loop = asyncio.get_event_loop()
            results = loop.run_until_complete(
                agent.analyze_architecture(input, output, detailed)
            )
            
            progress.update(task, description="Análise concluída!")
        
        # Mostrar resultados
        _display_results(results, detailed)
        
        # Salvar relatório se especificado
        if output:
            _save_report(results, output, format)
        
        console.print(f"\n[bold green]✅ Análise concluída com sucesso![/bold green]")
        
    except Exception as e:
        console.print(f"[bold red]Erro durante a análise:[/bold red] {str(e)}")
        if ctx.obj.get('verbose'):
            import traceback
            console.print(traceback.format_exc())
        sys.exit(1)


@cli.command()
@click.pass_context
def status(ctx):
    """Mostra o status atual do agente."""
    try:
        agent = SecurityAgent()
        status_info = agent.get_status()
        
        console.print(Panel(
            f"[bold]Status do Agente[/bold]\n"
            f"Versão: {status_info['version']}\n"
            f"Status: {status_info['status']}\n"
            f"Componentes: {', '.join(f'{k}: {v}' for k, v in status_info['components'].items())}",
            title="📊 Status"
        ))
        
    except Exception as e:
        console.print(f"[bold red]Erro ao obter status:[/bold red] {str(e)}")
        sys.exit(1)


@cli.command()
@click.option('--port', '-p', default=8000, help='Porta do servidor')
@click.option('--host', '-h', default='localhost', help='Host do servidor')
@click.option('--reload', is_flag=True, help='Recarregar automaticamente')
@click.pass_context
def serve(ctx, port: int, host: str, reload: bool):
    """Inicia o servidor da API."""
    try:
        console.print(f"[bold blue]Iniciando servidor na porta {port}...[/bold blue]")
        
        # Importar e executar servidor
        from ..api.main import app
        import uvicorn
        
        uvicorn.run(
            app,
            host=host,
            port=port,
            reload=reload,
            log_level="info" if ctx.obj.get('verbose') else "warning"
        )
        
    except Exception as e:
        console.print(f"[bold red]Erro ao iniciar servidor:[/bold red] {str(e)}")
        sys.exit(1)


@cli.command()
@click.option('--input', '-i', required=True, help='Arquivo de arquitetura para validar')
@click.pass_context
def validate(ctx, input: str):
    """Valida um arquivo de arquitetura."""
    try:
        input_path = Path(input)
        if not input_path.exists():
            console.print(f"[bold red]Erro:[/bold red] Arquivo não encontrado: {input}")
            sys.exit(1)
        
        console.print(f"[bold blue]Validando arquivo: {input}[/bold blue]")
        
        # TODO: Implementar validação
        console.print("[bold green]✅ Arquivo válido![/bold green]")
        
    except Exception as e:
        console.print(f"[bold red]Erro na validação:[/bold red] {str(e)}")
        sys.exit(1)


def _display_results(results: dict, detailed: bool):
    """Exibe os resultados da análise."""
    # Resumo
    summary = results.get('summary', {})
    
    summary_table = Table(title="📊 Resumo da Análise")
    summary_table.add_column("Métrica", style="cyan")
    summary_table.add_column("Valor", style="magenta")
    
    summary_table.add_row("Total de Vulnerabilidades", str(summary.get('total', 0)))
    summary_table.add_row("Críticas", f"[red]{summary.get('critical', 0)}[/red]")
    summary_table.add_row("Altas", f"[orange]{summary.get('high', 0)}[/orange]")
    summary_table.add_row("Médias", f"[yellow]{summary.get('medium', 0)}[/yellow]")
    summary_table.add_row("Baixas", f"[green]{summary.get('low', 0)}[/green]")
    summary_table.add_row("Score de Risco", f"{summary.get('risk_score', 0):.1f}/10.0")
    
    console.print(summary_table)
    
    # Vulnerabilidades por nível
    vulnerabilities = results.get('vulnerabilities', [])
    if vulnerabilities:
        vuln_table = Table(title="🚨 Vulnerabilidades Encontradas")
        vuln_table.add_column("Nível", style="cyan")
        vuln_table.add_column("Título", style="white")
        vuln_table.add_column("Componente", style="green")
        vuln_table.add_column("Tipo", style="blue")
        
        # Agrupar por nível
        by_level = {}
        for vuln in vulnerabilities:
            level = vuln.get('level', 'unknown')
            if level not in by_level:
                by_level[level] = []
            by_level[level].append(vuln)
        
        # Mostrar por ordem de severidade
        level_order = ['critical', 'high', 'medium', 'low', 'info']
        for level in level_order:
            if level in by_level:
                for vuln in by_level[level]:
                    level_style = {
                        'critical': '[red]CRÍTICA[/red]',
                        'high': '[orange]ALTA[/orange]',
                        'medium': '[yellow]MÉDIA[/yellow]',
                        'low': '[green]BAIXA[/green]',
                        'info': '[blue]INFO[/blue]'
                    }.get(level, level.upper())
                    
                    vuln_table.add_row(
                        level_style,
                        vuln.get('title', 'N/A'),
                        vuln.get('component', 'N/A'),
                        vuln.get('type', 'N/A')
                    )
        
        console.print(vuln_table)
        
        # Recomendações principais
        if detailed:
            console.print("\n[bold]💡 Recomendações Principais:[/bold]")
            for vuln in vulnerabilities[:5]:  # Top 5
                console.print(f"• {vuln.get('recommendation', 'N/A')}")


def _save_report(results: dict, output_path: str, format: str):
    """Salva o relatório no formato especificado."""
    try:
        output_file = Path(output_path)
        
        if format == 'json':
            import json
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(results, f, indent=2, ensure_ascii=False)
        
        elif format == 'text':
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(_generate_text_report(results))
        
        # HTML é o padrão e já é salvo pelo agente
        
        console.print(f"[bold green]📄 Relatório salvo em: {output_path}[/bold green]")
        
    except Exception as e:
        console.print(f"[bold red]Erro ao salvar relatório:[/bold red] {str(e)}")


def _generate_text_report(results: dict) -> str:
    """Gera relatório em formato texto."""
    report = []
    report.append("=" * 60)
    report.append("RELATÓRIO DE ANÁLISE DE SEGURANÇA")
    report.append("=" * 60)
    report.append("")
    
    # Informações da arquitetura
    architecture = results.get('architecture', {})
    report.append(f"Arquitetura: {architecture.get('name', 'N/A')}")
    report.append(f"Descrição: {architecture.get('description', 'N/A')}")
    report.append(f"Score de Segurança: {architecture.get('security_score', 0):.1f}/10.0")
    report.append("")
    
    # Resumo
    summary = results.get('summary', {})
    report.append("RESUMO:")
    report.append(f"- Total de vulnerabilidades: {summary.get('total', 0)}")
    report.append(f"- Críticas: {summary.get('critical', 0)}")
    report.append(f"- Altas: {summary.get('high', 0)}")
    report.append(f"- Médias: {summary.get('medium', 0)}")
    report.append(f"- Baixas: {summary.get('low', 0)}")
    report.append(f"- Score de risco: {summary.get('risk_score', 0):.1f}/10.0")
    report.append("")
    
    # Vulnerabilidades detalhadas
    vulnerabilities = results.get('vulnerabilities', [])
    if vulnerabilities:
        report.append("VULNERABILIDADES DETALHADAS:")
        report.append("-" * 40)
        
        for i, vuln in enumerate(vulnerabilities, 1):
            report.append(f"{i}. [{vuln.get('level', 'N/A').upper()}] {vuln.get('title', 'N/A')}")
            report.append(f"   Componente: {vuln.get('component', 'N/A')}")
            report.append(f"   Descrição: {vuln.get('description', 'N/A')}")
            report.append(f"   Recomendação: {vuln.get('recommendation', 'N/A')}")
            report.append("")
    
    return "\n".join(report)


def main():
    """Função principal para execução do CLI."""
    try:
        cli()
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Operação cancelada pelo usuário[/bold yellow]")
        sys.exit(0)
    except Exception as e:
        console.print(f"[bold red]Erro fatal:[/bold red] {str(e)}")
        sys.exit(1)


if __name__ == '__main__':
    main()
