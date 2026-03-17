# CAI-4: Herramienta de Detección de Spear Phishing (Consulta 4.2)

**Autores:** Security Team 4  
**Cliente:** INSEGUS (Empresa Farmacéutica)  

## Descripción
`evaluarCabeceras.py` es una herramienta desarrollada en Python para el análisis heurístico automatizado de cabeceras de correo electrónico (RFC 822). Su objetivo es detectar correos ilegítimos y ataques de *spear phishing* basándose en 10 reglas de negocio clave (Top Ten), utilizando exclusivamente las cabeceras del mensaje para preservar la confidencialidad del cuerpo del correo.

## Requisitos
- Python 3.8 o superior.
- No requiere librerías externas de terceros (utiliza la librería estándar `email` de Python para un parseo robusto).

## Modos de Uso

La herramienta admite tres modos de ejecución desde la terminal:

### 1. Análisis de un correo individual
Evalúa un único archivo de correo (en formato `.eml` o texto plano con las cabeceras) y muestra por pantalla la puntuación de riesgo (Risk Score), el veredicto final y las reglas que se han activado.

bash
python evaluarCabeceras.py muestras/correo_phishing_01.eml


### 2. Evaluación de Métricas con Dataset Etiquetado (Recomendado)
Ejecuta el motor de reglas sobre un conjunto de correos de prueba estructurados en un archivo JSON. Este modo calcula de forma automatizada las métricas estadísticas de rendimiento: Tasa de Falsos Positivos (FPR), Tasa de Falsos Negativos (FNR) y Cobertura (Recall).

bash
python evaluarCabeceras.py --dataset dataset.json


### 3. Demostración de Métricas (Entorno Sintético)
Modo de demostración que genera un dataset sintético en memoria (50 correos legítimos y 50 de phishing) para verificar el correcto funcionamiento de las fórmulas matemáticas de evaluación.

bash
python evaluarCabeceras.py --demo-metrics


## Estructura del Dataset
Para utilizar el modo `--dataset`, se debe proporcionar un archivo en formato `JSON` o `JSONL`. Cada entrada debe incluir:
- `label`: `true` (si es un correo malicioso/phishing) o `false` (si es un correo legítimo).
- `path`: La ruta relativa al archivo `.eml` correspondiente que se desea analizar.

**Ejemplo de `dataset.json`:**
json
[
  {
    "label": false,
    "path": "muestras/correo_legitimo_01.eml"
  },
  {
    "label": true,
    "path": "muestras/correo_phishing_01.eml"
  }
]


## Reglas de Evaluación (Top Ten)
El algoritmo asigna puntos de riesgo comprobando:
1. `R1`: SPF (Fallo o ausencia).
2. `R2`: DKIM (Fallo o ausencia).
3. `R3`: DMARC (Fallo o ausencia).
4. `R4`: Discrepancias entre `From` y `Return-Path`.
5. `R5`: Discrepancias entre `From` y `Reply-To`.
6. `R6`: Presencia de IPs no públicas en la traza de saltos `Received`.
7. `R7`: Anomalías en el dominio del `Message-ID`.
8. `R8`: Incoherencias temporales en la cabecera `Date`.
9. `R9`: Formatos de alto riesgo de ocultación (`Content-Type: text/html` o `base64`).
10. `R10`: Discrepancias entre `From` y `Sender`.

*Umbral de detección:* Se considera "Alto riesgo: posible phishing" todo correo que alcance o supere la puntuación de `6`.