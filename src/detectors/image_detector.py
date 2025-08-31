"""
Detector de Vulnerabilidades em Imagens de Arquitetura
=====================================================

Este detector analisa diagramas de arquitetura em formato de imagem,
extraindo informações usando OCR e análise visual para identificar
possíveis vulnerabilidades de segurança.
"""

import asyncio
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional
import cv2
import numpy as np
from PIL import Image
import easyocr
from skimage import measure, morphology
from skimage.measure import label, regionprops

from .base_detector import BaseDetector
from ..models.vulnerability import Vulnerability, VulnerabilityLevel, VulnerabilityType
from ..models.architecture import Component, ComponentType, TechnologyStack, SecurityLevel


class ImageArchitectureDetector(BaseDetector):
    """
    Detector que analisa imagens de diagramas de arquitetura
    para identificar vulnerabilidades de segurança.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        super().__init__(config)
        self.name = "Image Architecture Detector"
        self.description = "Analisa diagramas de arquitetura em formato de imagem"
        
        # Configurações de OCR
        self.ocr_reader = None
        self.min_confidence = 0.6
        
        # Configurações de análise de imagem
        self.min_component_size = 100
        self.max_component_size = 10000
        
        # Padrões de vulnerabilidade em texto
        self.vulnerability_patterns = {
            "database_exposed": [
                "database", "db", "mysql", "postgresql", "mongodb", "redis",
                "internet", "public", "external", "dmz"
            ],
            "weak_auth": [
                "password", "senha", "auth", "login", "user", "admin",
                "default", "padrão", "123", "admin123"
            ],
            "insecure_protocols": [
                "http://", "ftp://", "telnet", "ssh", "port 22", "port 21",
                "port 23", "unencrypted", "não criptografado"
            ],
            "exposed_ports": [
                "port 3306", "port 5432", "port 27017", "port 6379",
                "port 80", "port 443", "exposed", "exposto"
            ]
        }
        
        # Inicializar OCR
        self._init_ocr()
    
    def _init_ocr(self):
        """Inicializa o sistema de OCR."""
        try:
            # Tentar usar EasyOCR primeiro (mais robusto)
            self.ocr_reader = easyocr.Reader(['en', 'pt'])
            logging.info("EasyOCR inicializado com sucesso")
        except Exception as e:
            logging.warning(f"Falha ao inicializar EasyOCR: {e}")
            try:
                # Fallback para Tesseract
                import pytesseract
                self.ocr_reader = pytesseract
                logging.info("Tesseract OCR inicializado como fallback")
            except Exception as e2:
                logging.error(f"Falha ao inicializar OCR: {e2}")
                self.ocr_reader = None
    
    async def detect(self, input_data: Any) -> List[Vulnerability]:
        """
        Analisa uma imagem de arquitetura para detectar vulnerabilidades.
        
        Args:
            input_data: Caminho para a imagem ou dados da imagem
            
        Returns:
            Lista de vulnerabilidades detectadas
        """
        if not self.enabled:
            return []
        
        try:
            # Determinar o tipo de entrada
            if isinstance(input_data, str) or isinstance(input_data, Path):
                image_path = Path(input_data)
                if not image_path.exists():
                    logging.error(f"Arquivo de imagem não encontrado: {image_path}")
                    return []
                
                # Carregar e analisar a imagem
                vulnerabilities = await self._analyze_image_file(image_path)
            elif isinstance(input_data, bytes):
                # Dados binários da imagem
                vulnerabilities = await self._analyze_image_data(input_data)
            else:
                logging.error(f"Tipo de entrada não suportado: {type(input_data)}")
                return []
            
            return vulnerabilities
            
        except Exception as e:
            logging.error(f"Erro durante análise de imagem: {e}")
            return []
    
    async def _analyze_image_file(self, image_path: Path) -> List[Vulnerability]:
        """Analisa um arquivo de imagem."""
        try:
            # Carregar imagem
            image = cv2.imread(str(image_path))
            if image is None:
                logging.error(f"Não foi possível carregar a imagem: {image_path}")
                return []
            
            # Converter BGR para RGB
            image_rgb = cv2.cvtColor(image, cv2.COLOR_BGR2RGB)
            
            # Analisar a imagem
            return await self._analyze_image(image_rgb, str(image_path))
            
        except Exception as e:
            logging.error(f"Erro ao carregar arquivo de imagem: {e}")
            return []
    
    async def _analyze_image_data(self, image_data: bytes) -> List[Vulnerability]:
        """Analisa dados binários de uma imagem."""
        try:
            # Converter bytes para array numpy
            nparr = np.frombuffer(image_data, np.uint8)
            image = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
            
            if image is None:
                logging.error("Não foi possível decodificar os dados da imagem")
                return []
            
            # Converter BGR para RGB
            image_rgb = cv2.cvtColor(image, cv2.COLOR_BGR2RGB)
            
            # Analisar a imagem
            return await self._analyze_image(image_rgb, "dados_binarios")
            
        except Exception as e:
            logging.error(f"Erro ao processar dados da imagem: {e}")
            return []
    
    async def _analyze_image(self, image: np.ndarray, source: str) -> List[Vulnerability]:
        """Analisa uma imagem para detectar vulnerabilidades."""
        vulnerabilities = []
        
        try:
            # 1. Extrair texto usando OCR
            text_vulnerabilities = await self._extract_text_and_analyze(image, source)
            vulnerabilities.extend(text_vulnerabilities)
            
            # 2. Analisar componentes visuais
            visual_vulnerabilities = await self._analyze_visual_components(image, source)
            vulnerabilities.extend(visual_vulnerabilities)
            
            # 3. Analisar conectividade e topologia
            topology_vulnerabilities = await self._analyze_topology(image, source)
            vulnerabilities.extend(topology_vulnerabilities)
            
            # 4. Detectar padrões suspeitos
            pattern_vulnerabilities = await self._detect_suspicious_patterns(image, source)
            vulnerabilities.extend(pattern_vulnerabilities)
            
        except Exception as e:
            logging.error(f"Erro durante análise da imagem: {e}")
        
        return vulnerabilities
    
    async def _extract_text_and_analyze(self, image: np.ndarray, source: str) -> List[Vulnerability]:
        """Extrai texto da imagem e analisa por vulnerabilidades."""
        vulnerabilities = []
        
        if self.ocr_reader is None:
            logging.warning("OCR não disponível para análise de texto")
            return vulnerabilities
        
        try:
            # Extrair texto usando EasyOCR
            if hasattr(self.ocr_reader, 'readtext'):
                # EasyOCR
                results = self.ocr_reader.readtext(image)
                extracted_text = []
                
                for (bbox, text, confidence) in results:
                    if confidence >= self.min_confidence:
                        extracted_text.append(text.lower())
                        logging.debug(f"Texto extraído: {text} (confiança: {confidence:.2f})")
                
                # Analisar texto extraído
                vulnerabilities.extend(self._analyze_extracted_text(extracted_text, source))
            
            else:
                # Tesseract
                pil_image = Image.fromarray(image)
                text = self.ocr_reader.image_to_string(pil_image, lang='eng+por')
                extracted_text = text.lower().split()
                
                # Analisar texto extraído
                vulnerabilities.extend(self._analyze_extracted_text(extracted_text, source))
                
        except Exception as e:
            logging.error(f"Erro durante extração de texto: {e}")
        
        return vulnerabilities
    
    def _analyze_extracted_text(self, text_list: List[str], source: str) -> List[Vulnerability]:
        """Analisa texto extraído para identificar vulnerabilidades."""
        vulnerabilities = []
        
        # Verificar padrões de vulnerabilidade
        for pattern_type, keywords in self.vulnerability_patterns.items():
            for keyword in keywords:
                if any(keyword in text for text in text_list):
                    vuln = self._create_text_based_vulnerability(pattern_type, keyword, source)
                    if vuln:
                        vulnerabilities.append(vuln)
                        break  # Evitar duplicatas por tipo
        
        return vulnerabilities
    
    def _create_text_based_vulnerability(self, pattern_type: str, keyword: str, source: str) -> Optional[Vulnerability]:
        """Cria uma vulnerabilidade baseada em texto detectado."""
        if pattern_type == "database_exposed":
            return self.create_vulnerability(
                title="Banco de dados potencialmente exposto",
                description=f"Detectado texto relacionado a banco de dados ('{keyword}') em diagrama de arquitetura",
                component=f"Diagrama: {source}",
                vulnerability_type="Data",
                level="High",
                impact="Exposição de dados sensíveis",
                recommendation="Verificar se o banco de dados está protegido por firewall e não exposto à internet"
            )
        
        elif pattern_type == "weak_auth":
            return self.create_vulnerability(
                title="Possível configuração de autenticação fraca",
                description=f"Detectado texto relacionado a autenticação ('{keyword}') que pode indicar configurações inseguras",
                component=f"Diagrama: {source}",
                vulnerability_type="Authentication",
                level="Medium",
                impact="Acesso não autorizado ao sistema",
                recommendation="Implementar autenticação forte com MFA e políticas de senha robustas"
            )
        
        elif pattern_type == "insecure_protocols":
            return self.create_vulnerability(
                title="Protocolos de comunicação inseguros",
                description=f"Detectado uso de protocolos potencialmente inseguros ('{keyword}')",
                component=f"Diagrama: {source}",
                vulnerability_type="Network",
                level="High",
                impact="Interceptação de dados em trânsito",
                recommendation="Migrar para protocolos seguros (HTTPS, SFTP, SSH) e implementar criptografia"
            )
        
        elif pattern_type == "exposed_ports":
            return self.create_vulnerability(
                title="Portas potencialmente expostas",
                description=f"Detectada exposição de portas específicas ('{keyword}') que podem ser vulneráveis",
                component=f"Diagrama: {source}",
                vulnerability_type="Network",
                level="Medium",
                impact="Acesso não autorizado a serviços",
                recommendation="Verificar se as portas são necessárias e implementar controle de acesso adequado"
            )
        
        return None
    
    async def _analyze_visual_components(self, image: np.ndarray, source: str) -> List[Vulnerability]:
        """Analisa componentes visuais da imagem."""
        vulnerabilities = []
        
        try:
            # Converter para escala de cinza
            gray = cv2.cvtColor(image, cv2.COLOR_RGB2GRAY)
            
            # Detectar bordas
            edges = cv2.Canny(gray, 50, 150)
            
            # Detectar contornos
            contours, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
            
            # Analisar contornos para identificar componentes
            for contour in contours:
                area = cv2.contourArea(contour)
                if self.min_component_size < area < self.max_component_size:
                    # Analisar forma e características do componente
                    vuln = self._analyze_component_shape(contour, area, source)
                    if vuln:
                        vulnerabilities.append(vuln)
            
        except Exception as e:
            logging.error(f"Erro durante análise visual: {e}")
        
        return vulnerabilities
    
    def _analyze_component_shape(self, contour: np.ndarray, area: float, source: str) -> Optional[Vulnerability]:
        """Analisa a forma de um componente para identificar vulnerabilidades."""
        try:
            # Calcular características da forma
            perimeter = cv2.arcLength(contour, True)
            approx = cv2.approxPolyDP(contour, 0.02 * perimeter, True)
            
            # Detectar formas específicas que podem indicar componentes críticos
            if len(approx) == 4:  # Retângulo - possível servidor ou banco
                if area > 5000:  # Componente grande
                    return self.create_vulnerability(
                        title="Componente crítico potencialmente exposto",
                        description=f"Detectado componente retangular grande (área: {area:.0f}) que pode ser um servidor ou banco de dados",
                        component=f"Diagrama: {source}",
                        vulnerability_type="Infrastructure",
                        level="Medium",
                        impact="Exposição de infraestrutura crítica",
                        recommendation="Verificar se o componente está adequadamente protegido e isolado"
                    )
            
            elif len(approx) > 8:  # Forma complexa - possível rede ou cluster
                if area > 3000:
                    return self.create_vulnerability(
                        title="Arquitetura de rede complexa detectada",
                        description=f"Detectada arquitetura complexa com múltiplos componentes que pode ter pontos de falha",
                        component=f"Diagrama: {source}",
                        vulnerability_type="Architecture",
                        level="Low",
                        impact="Complexidade que pode levar a configurações incorretas",
                        recommendation="Documentar e revisar a arquitetura para identificar pontos de falha"
                    )
        
        except Exception as e:
            logging.error(f"Erro ao analisar forma do componente: {e}")
        
        return None
    
    async def _analyze_topology(self, image: np.ndarray, source: str) -> List[Vulnerability]:
        """Analisa a topologia da arquitetura na imagem."""
        vulnerabilities = []
        
        try:
            # Detectar linhas de conexão
            gray = cv2.cvtColor(image, cv2.COLOR_RGB2GRAY)
            
            # Detectar linhas usando transformada de Hough
            lines = cv2.HoughLinesP(gray, 1, np.pi/180, threshold=50, 
                                   minLineLength=30, maxLineGap=10)
            
            if lines is not None:
                # Analisar conectividade
                connection_count = len(lines)
                
                if connection_count > 20:
                    vulnerabilities.append(self.create_vulnerability(
                        title="Arquitetura altamente conectada",
                        description=f"Detectadas {connection_count} conexões que podem indicar arquitetura complexa e vulnerável",
                        component=f"Diagrama: {source}",
                        vulnerability_type="Architecture",
                        level="Medium",
                        impact="Complexidade que pode levar a configurações incorretas de segurança",
                        recommendation="Revisar e simplificar a arquitetura, implementar segmentação de rede"
                    ))
                
                # Verificar se há conexões diretas para componentes críticos
                vulnerabilities.extend(self._analyze_critical_connections(lines, source))
        
        except Exception as e:
            logging.error(f"Erro durante análise de topologia: {e}")
        
        return vulnerabilities
    
    def _analyze_critical_connections(self, lines: np.ndarray, source: str) -> List[Vulnerability]:
        """Analisa conexões críticas na arquitetura."""
        vulnerabilities = []
        
        try:
            # Detectar conexões que podem ser problemáticas
            for line in lines:
                x1, y1, x2, y2 = line[0]
                length = np.sqrt((x2-x1)**2 + (y2-y1)**2)
                
                # Conexões muito longas podem indicar componentes distantes e vulneráveis
                if length > 200:  # Ajustar threshold conforme necessário
                    vulnerabilities.append(self.create_vulnerability(
                        title="Conexão de longa distância detectada",
                        description=f"Detectada conexão de {length:.0f} pixels que pode indicar componentes distribuídos vulneráveis",
                        component=f"Diagrama: {source}",
                        vulnerability_type="Network",
                        level="Low",
                        impact="Possível exposição de componentes distribuídos",
                        recommendation="Verificar se as conexões de longa distância são seguras e criptografadas"
                    ))
        
        except Exception as e:
            logging.error(f"Erro ao analisar conexões críticas: {e}")
        
        return vulnerabilities
    
    async def _detect_suspicious_patterns(self, image: np.ndarray, source: str) -> List[Vulnerability]:
        """Detecta padrões suspeitos na imagem."""
        vulnerabilities = []
        
        try:
            # Detectar cores suspeitas (vermelho pode indicar alertas)
            hsv = cv2.cvtColor(image, cv2.COLOR_RGB2HSV)
            
            # Definir range para vermelho
            lower_red1 = np.array([0, 50, 50])
            upper_red1 = np.array([10, 255, 255])
            lower_red2 = np.array([170, 50, 50])
            upper_red2 = np.array([180, 255, 255])
            
            # Criar máscaras para vermelho
            mask1 = cv2.inRange(hsv, lower_red1, upper_red1)
            mask2 = cv2.inRange(hsv, lower_red2, upper_red2)
            red_mask = mask1 + mask2
            
            # Contar pixels vermelhos
            red_pixels = cv2.countNonZero(red_mask)
            total_pixels = image.shape[0] * image.shape[1]
            red_percentage = (red_pixels / total_pixels) * 100
            
            if red_percentage > 5:  # Mais de 5% de vermelho
                vulnerabilities.append(self.create_vulnerability(
                    title="Possíveis alertas de segurança detectados",
                    description=f"Detectado {red_percentage:.1f}% de pixels vermelhos que podem indicar alertas de segurança",
                    component=f"Diagrama: {source}",
                    vulnerability_type="Configuration",
                    level="Medium",
                    impact="Indicadores visuais de problemas de segurança",
                    recommendation="Revisar todos os componentes marcados em vermelho no diagrama"
                ))
        
        except Exception as e:
            logging.error(f"Erro durante detecção de padrões: {e}")
        
        return vulnerabilities
    
    def get_supported_formats(self) -> List[str]:
        """Retorna os formatos de imagem suportados."""
        return ['.png', '.jpg', '.jpeg', '.bmp', '.tiff', '.gif']
    
    def get_capabilities(self) -> Dict[str, Any]:
        """Retorna as capacidades do detector."""
        return {
            "name": self.name,
            "description": self.description,
            "supported_formats": self.get_supported_formats(),
            "ocr_enabled": self.ocr_reader is not None,
            "visual_analysis": True,
            "topology_analysis": True,
            "pattern_detection": True
        }
