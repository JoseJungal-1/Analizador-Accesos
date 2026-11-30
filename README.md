# Analizador de accesos

Proyecto educativo en Python para analizar registros **ficticios** de inicio
de sesión. Detecta ventanas con varios intentos fallidos, imprime un resumen
en la terminal y puede crear informes CSV y HTML con una gráfica sencilla.
Utiliza solo la biblioteca estándar de Python; no requiere instalar paquetes.

> Una alerta es una señal para revisar. No demuestra ni confirma que haya
> ocurrido un ataque.

## Requisitos

- Python 3.11 o posterior.
- Visual Studio Code es opcional; también puede usarse PowerShell.

Abre la terminal en la carpeta del proyecto:

```powershell
cd "C:\Analizador Accesos\analizador-accesos"
```

Si existe el entorno virtual del proyecto, actívalo:

```powershell
.\.venv\Scripts\Activate.ps1
```

Si PowerShell no permite activarlo, no es necesario cambiar su política.
Ejecuta los comandos con `.\.venv\Scripts\python.exe` en vez de `python`.

## Formato de los registros

El CSV de entrada debe tener estas cuatro columnas, en este orden:

```csv
fecha_hora,ip,usuario,resultado
2026-11-30 09:00:00,198.51.100.24,usuario_demo,fallido
```

- `fecha_hora`: fecha y hora con el formato `AAAA-MM-DD HH:MM:SS`.
- `ip`: una dirección IPv4 o IPv6 válida.
- `usuario`: identificador no vacío.
- `resultado`: `fallido` o `exitoso`.

El programa valida todas las filas, incluso las que queden fuera del período
seleccionado. Los ejemplos usan direcciones reservadas para documentación y
nombres inventados; no contienen registros reales ni credenciales.

## Cómo se detectan las alertas

El analizador descarta los registros exitosos para la detección, agrupa los
fallidos por IP y los ordena por fecha. Para cada intento revisa los fallidos
de esa IP dentro de la ventana móvil configurada; el límite exacto de la
ventana cuenta. Al alcanzar el umbral, registra una fila con el número de
intentos y el inicio y fin de esa ventana. Por eso una misma IP puede aparecer
en más de una alerta mientras continúe acumulando fallos.

## Uso básico

Desde la carpeta del proyecto:

```powershell
python main.py datos\inicios_con_alertas.csv alertas.csv
```

El programa muestra en la terminal cuántos registros procesó, cuántos fueron
fallidos o exitosos, cuántas IPs tuvieron fallos y cuántas alertas detectó.
El CSV incluye `ip`, `intentos_fallidos`, `intervalo_inicio` e
`intervalo_fin`. Si omites el nombre de salida, se usa `alertas.csv`:

```powershell
python main.py datos\inicios_con_alertas.csv
```

### Ajustar detección y generar informe HTML

`--umbral` determina cuántos fallos se necesitan para una alerta.
`--ventana-minutos` define el período móvil. Los valores predeterminados son
cinco intentos en diez minutos. `--html` también crea un informe HTML
independiente; puedes indicar el nombre del archivo o dejar que use
`informe.html`.

```powershell
python main.py datos\inicios_con_alertas.csv alertas.csv `
  --umbral 5 --ventana-minutos 10 --html informe.html
```

Si solo quieres usar el nombre HTML predeterminado:

```powershell
python main.py datos\inicios_con_alertas.csv alertas.csv --html
```

El HTML incluye un resumen, una gráfica de barras para las diez IPs con más
intentos por ventana y una tabla con todas las alertas. No depende de
JavaScript, fuentes ni servicios externos.

### Filtrar por fechas

`--desde` y `--hasta` aceptan fechas `AAAA-MM-DD` y ambos extremos son
inclusivos. Puedes usar uno o ambos argumentos:

```powershell
python main.py datos\inicios_con_alertas.csv alertas.csv `
  --desde 2026-11-30 --hasta 2026-11-30 --html
```

### Ver las opciones

```powershell
python main.py --help
```

## Ejecutar las pruebas

```powershell
python -m unittest discover -s tests -v
```

Las pruebas cubren los límites de las ventanas, umbrales configurables,
validación del CSV, filtros inclusivos, resumen en terminal y generación de
informes.

## Estructura

- `main.py`: lectura y validación de datos, detección, CLI e informes.
- `datos\`: CSV de ejemplo con datos sintéticos.
- `tests\test_main.py`: pruebas automatizadas con `unittest`.

## Uso responsable y publicación

Usa solo registros sintéticos o datos que tengas autorización para analizar.
Antes de publicar el proyecto, revisa que no incluyas registros reales,
contraseñas, tokens u otra información confidencial. Las alertas sirven para
priorizar una revisión; por sí solas no prueban una intrusión.
