# Proyecto_SVRR — Sistema de Verificación de Reputación de Red

Proyecto desarrollado en **Python 3.11.7** para verificar la reputación pública de **IPs, dominios y URLs** mediante fuentes OSINT. El sistema normaliza la entrada, resuelve dominios a IPs, consulta DNSBLs/APIs/feeds, genera hallazgos estructurados, calcula un score de riesgo de 0 a 100 y crea un informe PDF con ReportLab.

> Este repositorio se publica como versión genérica/portfolio. No incluye logos corporativos, informes reales generados, API keys ni datos de clientes.

---

## Características principales

- Acepta IPv4, IPv6, dominios y URLs completas.
- Normaliza entradas con esquemas, puertos, credenciales, corchetes IPv6 o indicadores modificados.
- Resuelve dominios a registros **A** y **AAAA**.
- Consulta fuentes OSINT públicas y APIs externas.
- Detecta IPs no públicas o no aplicables a reputación pública mediante clasificación local y precheck de bogons.
- Ejecuta consultas concurrentes para mejorar rendimiento.
- Genera hallazgos con estados normalizados: `marcado`, `limpio`, `error`, `saltado`, `tiempo agotado` o `sin soporte`.
- Calcula un score de riesgo de **0 a 100**.
- Asigna nivel de riesgo: `bajo`, `medio`, `alto` o `critico`.
- Genera informes PDF en `SVRR/data/reports/`.
- Permite ejecución con o sin API key de abuse.ch.

---

## Estructura del proyecto

```text
Proyecto_SVRR/
├── README.md
├── requirements.txt
├── .gitignore
└── SVRR/
    ├── main.py
    ├── assets/
    │   └── .gitkeep
    ├── config/
    │   └── sources.yml
    ├── core/
    │   ├── config_loader.py
    │   ├── engine.py
    │   ├── input_handler.py
    │   ├── models.py
    │   ├── resolver.py
    │   ├── scoring.py
    │   └── utils.py
    ├── sources/
    │   ├── base_source.py
    │   ├── dnsbl_blocklistde.py
    │   ├── dnsbl_dronebl.py
    │   ├── dnsbl_spamcop_scbl.py
    │   ├── api_threatfox.py
    │   ├── api_urlhaus_host.py
    │   ├── api_hunting_fplist.py
    │   └── feed_feodo_tracker_ioc_json.py
    ├── report/
    │   ├── template.py
    │   └── pdf_builder.py
    └── data/
        └── reports/
            └── .gitkeep
```

---

## Instalación

Desde la raíz del proyecto:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Si PowerShell bloquea la activación del entorno virtual, se puede usar directamente el Python del entorno:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

---

## Ejecución

Ejemplo con IP:

```powershell
.\.venv\Scripts\python.exe -m SVRR.main 8.8.8.8
```

Ejemplo con dominio:

```powershell
.\.venv\Scripts\python.exe -m SVRR.main example.com
```

Ejemplo con URL:

```powershell
.\.venv\Scripts\python.exe -m SVRR.main https://example.com/login
```

El programa preguntará si se desea continuar sin API key o introducir una Auth-Key para consultar fuentes que la requieran.

---

## Uso de API key de abuse.ch

Algunas fuentes externas requieren una Auth-Key. La clave no debe escribirse directamente en el código ni subirse al repositorio.

Opción 1: introducirla cuando el programa la solicite por terminal.

Opción 2: configurarla como variable de entorno en PowerShell:

```powershell
$env:ABUSECH_AUTH_KEY="TU_API_KEY_AQUI"
```

Para dejarla persistente en Windows:

```powershell
setx ABUSECH_AUTH_KEY "TU_API_KEY_AQUI"
```

Después de usar `setx`, se debe cerrar y volver a abrir la terminal.

---

## Fuentes OSINT incluidas

El sistema está preparado para consultar fuentes DNSBL, APIs y feeds definidos en `SVRR/config/sources.yml`. Entre las fuentes implementadas se incluyen:

- SpamCop SCBL.
- Blocklist.de DNSBL.
- DroneBL.
- ThreatFox API.
- URLhaus Host API.
- Hunting/FPLIST de abuse.ch.
- Feodo Tracker IOC JSON feed.
- Precheck de bogons mediante Team Cymru.

La disponibilidad de cada fuente depende de su configuración, conectividad, límites externos y necesidad de Auth-Key.

---

## Flujo interno

1. `main.py` recibe el target por línea de comandos.
2. `input_handler.py` normaliza la entrada.
3. Si el target es dominio o URL, `resolver.py` intenta resolver registros A/AAAA.
4. `engine.py` clasifica IPs no públicas y ejecuta prechecks.
5. El motor lanza fuentes compatibles mediante concurrencia.
6. Cada fuente devuelve `Finding` normalizados.
7. `scoring.py` calcula score y nivel de riesgo.
8. `template.py` transforma el resultado en contexto de informe.
9. `pdf_builder.py` genera el PDF final.

---

## Informes PDF

Los PDFs se generan en:

```text
SVRR/data/reports/
```

Esta carpeta se mantiene en el repositorio con `.gitkeep`, pero los informes generados se ignoran mediante `.gitignore` porque pueden contener datos sensibles o resultados reales de análisis.

### Logo opcional

Por motivos de propiedad intelectual, no se incluye ningún logo corporativo en este repositorio. Si se desea personalizar localmente el informe, se puede añadir un archivo:

```text
SVRR/assets/logo.png
```

Si ese archivo no existe, el informe se genera igualmente sin logo.

---

## Dependencias

Las dependencias principales están declaradas en `requirements.txt`:

- `certifi`
- `dnspython`
- `PyYAML`
- `reportlab`
- `pillow`

---

## Recomendaciones antes de publicar o compartir

No deben subirse al repositorio:

- Entornos virtuales (`.venv/`).
- Cachés de Python (`__pycache__/`, `*.pyc`).
- Informes PDF generados.
- API keys, ficheros `.env` o secretos.
- Logos corporativos o recursos privados.
- Datos reales de clientes o evidencias sensibles.

---

## Limitaciones

- El resultado depende de fuentes OSINT externas, por lo que puede haber falsos positivos o falsos negativos.
- Un resultado limpio no garantiza ausencia de riesgo.
- Un timeout o error en una fuente no significa que el target sea seguro o malicioso.
- Las IPs privadas/reservadas se reportan como no aplicables a reputación pública.
- Algunas fuentes requieren Auth-Key y pueden rechazar claves inválidas, revocadas o no autorizadas.

---

## Licencia


Este proyecto se publica bajo la licencia MIT.

Puedes consultar los términos completos en el archivo [LICENSE](LICENSE).

Nota: este repositorio no incluye logos, marcas, claves API, informes generados ni información privada de terceros. El proyecto se publica como versión técnica y genérica del sistema SVRR.
