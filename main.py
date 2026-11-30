"""Analizador educativo de registros ficticios de inicio de sesión."""

import argparse
import csv
import html
import ipaddress
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path


# El formato de entrada y los valores predeterminados se mantienen centralizados.
EXPECTED_HEADERS = ["fecha_hora", "ip", "usuario", "resultado"]
ALERT_THRESHOLD = 5
WINDOW = timedelta(minutes=10)
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
DATE_FORMAT = "%Y-%m-%d"


class LogDataError(ValueError):
    """Error de formato en el CSV de registros."""


@dataclass(frozen=True)
class Alert:
    """Ventana de intentos fallidos que alcanza el umbral configurado."""

    ip: str
    attempts: int
    start: datetime
    end: datetime


@dataclass
class LogData:
    """Registros y contadores correspondientes al período seleccionado."""

    failed_by_ip: dict[str, list[datetime]]
    total_records: int
    failed_records: int
    successful_records: int


def load_log_data(
    input_path: Path,
    start_date: date | None = None,
    end_date: date | None = None,
) -> LogData:
    """Valida el CSV, aplica el período inclusivo y agrupa los fallos por IP."""
    failed_by_ip: dict[str, list[datetime]] = defaultdict(list)
    total_records = 0
    failed_records = 0
    successful_records = 0

    with input_path.open("r", encoding="utf-8-sig", newline="") as csv_file:
        reader = csv.DictReader(csv_file)
        if reader.fieldnames != EXPECTED_HEADERS:
            expected = ", ".join(EXPECTED_HEADERS)
            raise LogDataError(f"Las columnas deben ser exactamente: {expected}.")

        try:
            for row in reader:
                row_number = reader.line_num
                if None in row or any(row.get(header) is None for header in EXPECTED_HEADERS):
                    raise LogDataError(
                        f"Fila {row_number}: cantidad incorrecta de columnas."
                    )

                # Primero se valida cada fila; los filtros no ocultan datos mal formados.
                timestamp_text = row["fecha_hora"].strip()
                try:
                    timestamp = datetime.strptime(timestamp_text, TIMESTAMP_FORMAT)
                except ValueError as exc:
                    raise LogDataError(
                        f"Fila {row_number}: fecha_hora debe tener el formato "
                        f"AAAA-MM-DD HH:MM:SS."
                    ) from exc

                ip_text = row["ip"].strip()
                try:
                    ip = str(ipaddress.ip_address(ip_text))
                except ValueError as exc:
                    raise LogDataError(f"Fila {row_number}: IP no válida.") from exc

                if not row["usuario"].strip():
                    raise LogDataError(f"Fila {row_number}: usuario no puede estar vacío.")

                result = row["resultado"].strip().lower()
                if result not in {"fallido", "exitoso"}:
                    raise LogDataError(
                        f"Fila {row_number}: resultado debe ser 'fallido' o 'exitoso'."
                    )
                if start_date is not None and timestamp.date() < start_date:
                    continue
                if end_date is not None and timestamp.date() > end_date:
                    continue

                total_records += 1
                if result == "fallido":
                    failed_records += 1
                    failed_by_ip[ip].append(timestamp)
                else:
                    successful_records += 1
        except csv.Error as exc:
            raise LogDataError(f"CSV no válido: {exc}") from exc

    return LogData(
        failed_by_ip=dict(failed_by_ip),
        total_records=total_records,
        failed_records=failed_records,
        successful_records=successful_records,
    )


def load_failed_attempts(input_path: Path) -> dict[str, list[datetime]]:
    """Compatibilidad: carga solo los intentos fallidos agrupados por IP."""
    return load_log_data(input_path).failed_by_ip


def find_alerts(
    failed_by_ip: dict[str, list[datetime]],
    threshold: int = ALERT_THRESHOLD,
    window: timedelta = WINDOW,
) -> list[Alert]:
    """Encuentra ventanas móviles que contienen al menos `threshold` intentos."""
    if threshold < 1:
        raise ValueError("El umbral debe ser mayor que cero.")
    if window <= timedelta(0):
        raise ValueError("La ventana de tiempo debe ser mayor que cero.")

    alerts: list[Alert] = []
    for ip, timestamps in sorted(failed_by_ip.items()):
        ordered = sorted(timestamps)
        left = 0

        for right, timestamp in enumerate(ordered):
            # Se descartan los fallos anteriores al límite inclusivo de la ventana.
            while timestamp - ordered[left] > window:
                left += 1

            attempts = right - left + 1
            if attempts >= threshold:
                alerts.append(
                    Alert(
                        ip=ip,
                        attempts=attempts,
                        start=ordered[left],
                        end=timestamp,
                    )
                )

    return alerts


def write_alerts(output_path: Path, alerts: list[Alert]) -> None:
    """Escribe el archivo CSV de alertas, incluso cuando no hay resultados."""
    with output_path.open("w", encoding="utf-8", newline="") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(
            ["ip", "intentos_fallidos", "intervalo_inicio", "intervalo_fin"]
        )
        for alert in alerts:
            writer.writerow(
                [
                    alert.ip,
                    alert.attempts,
                    alert.start.strftime(TIMESTAMP_FORMAT),
                    alert.end.strftime(TIMESTAMP_FORMAT),
                ]
            )


def build_chart(alerts: list[Alert]) -> str:
    """Construye barras HTML/CSS con el máximo de fallos observado por IP."""
    max_attempts_by_ip: dict[str, int] = {}
    for alert in alerts:
        max_attempts_by_ip[alert.ip] = max(
            max_attempts_by_ip.get(alert.ip, 0), alert.attempts
        )

    if not max_attempts_by_ip:
        return "<p class=\"empty\">No se detectaron alertas para graficar.</p>"

    # El gráfico se limita a diez IPs para que el informe siga siendo legible.
    ranked_ips = sorted(
        max_attempts_by_ip.items(), key=lambda item: (-item[1], item[0])
    )[:10]
    largest_value = max(value for _, value in ranked_ips)
    bars = []
    for ip, attempts in ranked_ips:
        width = max(4, round(attempts / largest_value * 100))
        bars.append(
            "<div class=\"bar-row\">"
            f"<span class=\"bar-label\">{html.escape(ip)}</span>"
            "<div class=\"bar-track\">"
            f"<div class=\"bar\" style=\"width: {width}%\"></div></div>"
            f"<span class=\"bar-value\">{attempts}</span></div>"
        )
    return "\n".join(bars)


def write_html_report(
    output_path: Path,
    alerts: list[Alert],
    data: LogData,
    threshold: int,
    window_minutes: int,
    start_date: date | None,
    end_date: date | None,
) -> None:
    """Genera un informe HTML independiente con resumen, gráfica y detalle."""
    period = "Todo el período disponible"
    if start_date is not None or end_date is not None:
        period = (
            f"{start_date.strftime(DATE_FORMAT) if start_date else 'Inicio'} — "
            f"{end_date.strftime(DATE_FORMAT) if end_date else 'Fin'}"
        )

    if alerts:
        table_rows = "\n".join(
            "<tr>"
            f"<td>{html.escape(alert.ip)}</td>"
            f"<td>{alert.attempts}</td>"
            f"<td>{alert.start.strftime(TIMESTAMP_FORMAT)}</td>"
            f"<td>{alert.end.strftime(TIMESTAMP_FORMAT)}</td>"
            "</tr>"
            for alert in alerts
        )
    else:
        table_rows = (
            '<tr><td colspan="4" class="empty">No se detectaron alertas.</td></tr>'
        )

    report = f"""<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Informe del analizador de accesos</title>
  <style>
    :root {{ color-scheme: light; font-family: Segoe UI, Arial, sans-serif; }}
    body {{ background: #f3f6fb; color: #172033; margin: 0; padding: 2rem; }}
    main {{ margin: 0 auto; max-width: 1000px; }}
    h1, h2 {{ color: #172033; }}
    .note {{ color: #526078; }}
    .cards {{ display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); }}
    .card, section {{ background: #fff; border: 1px solid #dce3ee; border-radius: 12px; padding: 1rem; }}
    .card strong {{ display: block; font-size: 1.7rem; margin-top: .35rem; }}
    section {{ margin-top: 1.25rem; overflow-x: auto; }}
    .bar-row {{ align-items: center; display: grid; gap: .75rem; grid-template-columns: 150px 1fr 40px; margin: .7rem 0; }}
    .bar-label {{ font-family: Consolas, monospace; overflow-wrap: anywhere; }}
    .bar-track {{ background: #e7edf5; border-radius: 99px; height: 14px; }}
    .bar {{ background: #2864dc; border-radius: 99px; height: 100%; }}
    .bar-value {{ font-weight: 600; }}
    table {{ border-collapse: collapse; min-width: 650px; width: 100%; }}
    th, td {{ border-bottom: 1px solid #e4e9f1; padding: .7rem; text-align: left; }}
    th {{ background: #f7f9fc; }}
    .empty {{ color: #657187; padding: 1rem; text-align: center; }}
    @media (max-width: 600px) {{ body {{ padding: 1rem; }} .bar-row {{ grid-template-columns: 100px 1fr 30px; }} }}
  </style>
</head>
<body>
<main>
  <h1>Informe del analizador de accesos</h1>
  <p class="note">Período: {html.escape(period)} · Regla: {threshold} o más intentos fallidos en {window_minutes} minutos.</p>
  <div class="cards">
    <div class="card">Registros analizados<strong>{data.total_records}</strong></div>
    <div class="card">Intentos fallidos<strong>{data.failed_records}</strong></div>
    <div class="card">Inicios exitosos<strong>{data.successful_records}</strong></div>
    <div class="card">Alertas<strong>{len(alerts)}</strong></div>
  </div>
  <section>
    <h2>Intentos por IP (máximo por ventana)</h2>
    {build_chart(alerts)}
  </section>
  <section>
    <h2>Detalle de alertas</h2>
    <table>
      <thead><tr><th>IP</th><th>Intentos fallidos</th><th>Inicio</th><th>Fin</th></tr></thead>
      <tbody>{table_rows}</tbody>
    </table>
  </section>
  <p class="note">Una alerta es una señal para revisar, no una confirmación de ataque. Usa únicamente datos autorizados y evita incluir información personal en informes compartidos.</p>
</main>
</body>
</html>
"""
    with output_path.open("w", encoding="utf-8", newline="") as report_file:
        report_file.write(report)


def parse_date(value: str) -> date:
    """Convierte una fecha ISO del argumento CLI y comunica el formato esperado."""
    try:
        return datetime.strptime(value, DATE_FORMAT).date()
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"fecha no válida: {value!r}; usa el formato AAAA-MM-DD."
        ) from exc


def positive_int(value: str) -> int:
    """Valida argumentos enteros que deben ser positivos."""
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("debe ser un número entero.") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("debe ser mayor que cero.")
    return number


def main(argv: list[str] | None = None) -> int:
    """Procesa argumentos, analiza los registros y escribe los informes."""
    parser = argparse.ArgumentParser(
        description="Analiza registros ficticios y detecta patrones de fallos."
    )
    parser.add_argument("entrada", help="CSV con fecha_hora, ip, usuario y resultado.")
    parser.add_argument(
        "salida",
        nargs="?",
        default="alertas.csv",
        help="CSV de alertas (por defecto: alertas.csv).",
    )
    parser.add_argument(
        "--umbral",
        type=positive_int,
        default=ALERT_THRESHOLD,
        help=f"intentos fallidos necesarios para alertar (por defecto: {ALERT_THRESHOLD}).",
    )
    parser.add_argument(
        "--ventana-minutos",
        type=positive_int,
        default=int(WINDOW.total_seconds() // 60),
        help="duración de la ventana en minutos (por defecto: 10).",
    )
    parser.add_argument(
        "--desde",
        type=parse_date,
        help="incluir registros desde esta fecha, inclusive (AAAA-MM-DD).",
    )
    parser.add_argument(
        "--hasta",
        type=parse_date,
        help="incluir registros hasta esta fecha, inclusive (AAAA-MM-DD).",
    )
    parser.add_argument(
        "--html",
        nargs="?",
        const="informe.html",
        metavar="ARCHIVO",
        help="genera también un informe HTML (por defecto: informe.html).",
    )
    args = parser.parse_args(argv)
    input_path = Path(args.entrada)
    output_path = Path(args.salida)
    html_path = Path(args.html) if args.html else None

    if args.desde and args.hasta and args.desde > args.hasta:
        parser.error("--desde no puede ser posterior a --hasta.")

    # Evita sobrescribir accidentalmente la entrada o reutilizar una salida.
    output_paths = [output_path]
    if html_path is not None:
        output_paths.append(html_path)
    resolved_paths = [path.resolve() for path in [input_path, *output_paths]]
    if len(set(resolved_paths)) != len(resolved_paths):
        print(
            "Error: los archivos de entrada y salida deben tener rutas distintas.",
            file=sys.stderr,
        )
        return 1

    try:
        data = load_log_data(input_path, args.desde, args.hasta)
        alerts = find_alerts(
            data.failed_by_ip,
            threshold=args.umbral,
            window=timedelta(minutes=args.ventana_minutos),
        )
        write_alerts(output_path, alerts)
        if html_path is not None:
            write_html_report(
                html_path,
                alerts,
                data,
                args.umbral,
                args.ventana_minutos,
                args.desde,
                args.hasta,
            )
    except FileNotFoundError as exc:
        print(f"Error: no se encontró el archivo: {exc.filename}", file=sys.stderr)
        return 1
    except (LogDataError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print("Análisis completado.")
    print(f"  Registros analizados: {data.total_records}")
    print(f"  Intentos fallidos: {data.failed_records}")
    print(f"  Inicios exitosos: {data.successful_records}")
    print(f"  IPs con fallos: {len(data.failed_by_ip)}")
    print(f"  Alertas detectadas: {len(alerts)}")
    print(f"  CSV de alertas: {output_path}")
    if html_path is not None:
        print(f"  Informe HTML: {html_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
