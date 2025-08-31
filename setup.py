"""
Setup do Agente de Segurança
============================

Script de instalação e configuração do projeto.
"""

from setuptools import setup, find_packages
import os

# Ler o README
def read_readme():
    with open("README.md", "r", encoding="utf-8") as fh:
        return fh.read()

# Ler requirements
def read_requirements():
    with open("requirements.txt", "r", encoding="utf-8") as fh:
        return [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="security-agent",
    version="1.0.0",
    author="Equipe de Segurança",
    author_email="seguranca@exemplo.com",
    description="Agente inteligente para detecção de vulnerabilidades em arquiteturas",
    long_description=read_readme(),
    long_description_content_type="text/markdown",
    url="https://github.com/exemplo/security-agent",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: System Administrators",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Topic :: Software Development :: Libraries :: Python Modules",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.8",
    install_requires=read_requirements(),
    extras_require={
        "dev": [
            "pytest>=6.0",
            "pytest-asyncio>=0.18.0",
            "pytest-cov>=2.10.0",
            "black>=21.0",
            "flake8>=3.8",
            "mypy>=0.800",
        ],
        "docs": [
            "sphinx>=4.0.0",
            "sphinx-rtd-theme>=1.0.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "security-agent=src.cli.main:main",
        ],
    },
    include_package_data=True,
    package_data={
        "": ["*.yaml", "*.yml", "*.json", "*.html", "*.css"],
    },
    keywords="security, vulnerability, detection, architecture, analysis, cybersecurity",
    project_urls={
        "Bug Reports": "https://github.com/exemplo/security-agent/issues",
        "Source": "https://github.com/exemplo/security-agent",
        "Documentation": "https://security-agent.readthedocs.io/",
    },
)
