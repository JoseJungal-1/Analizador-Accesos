"""Pruebas del análisis, los filtros y los informes del proyecto."""

import csv
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, date, timedelta
from io import StringIO
from pathlib import Path

from main import (
    Alert,
    LogDataError,
    build_chart,
    find_alerts,
    load_failed_attempts,
    load_log_data,
    main,
)


class FindAlertsTests(unittest.TestCase):
    """Comprueba el umbral y los límites inclusivos de las ventanas."""

    def test_detects_five_attempts_at_inclusive_ten_minute_boundary(self):
        start = datetime(2026, 11, 30, 9, 0)
        timestamps = [start.replace(minute=minute) for minute in (0, 2, 4, 8, 10)]

        alerts = find_alerts({"198.51.100.24": timestamps})

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].attempts, 5)
        self.assertEqual(alerts[0].start, timestamps[0])
        self.assertEqual(alerts[0].end, timestamps[-1])

    def test_does_not_alert_when_fifth_attempt_is_outside_window(self):
        start = datetime(2026, 11, 30, 9, 0)
        timestamps = [start.replace(minute=minute) for minute in (0, 2, 4, 6, 11)]

        self.assertEqual(find_alerts({"198.51.100.24": timestamps}), [])

    def test_uses_custom_threshold_and_window(self):
        start = datetime(2026, 11, 30, 9, 0)
        timestamps = [start + timedelta(minutes=minute) for minute in (0, 2, 5)]

        alerts = find_alerts(
            {"198.51.100.24": timestamps},
            threshold=3,
            window=timedelta(minutes=5),
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].attempts, 3)

    def test_rejects_non_positive_threshold(self):
        with self.assertRaisesRegex(ValueError, "umbral"):
            find_alerts({}, threshold=0)

    def test_ignores_successful_records_and_keeps_ips_separate(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_path = Path(temporary_directory) / "registros.csv"
            input_path.write_text(
                "fecha_hora,ip,usuario,resultado\n"
                "2026-11-30 09:00:00,198.51.100.24,demo,fallido\n"
                "2026-11-30 09:01:00,198.51.100.24,demo,fallido\n"
                "2026-11-30 09:02:00,198.51.100.24,demo,exitoso\n"
                "2026-11-30 09:03:00,198.51.100.24,demo,fallido\n"
                "2026-11-30 09:04:00,198.51.100.24,demo,fallido\n"
                "2026-11-30 09:05:00,203.0.113.8,demo,fallido\n",
                encoding="utf-8",
            )

            failed_by_ip = load_failed_attempts(input_path)

        self.assertEqual(len(find_alerts(failed_by_ip)), 0)


class InputValidationTests(unittest.TestCase):
    """Verifica el formato de entrada y que los límites de fecha sean inclusivos."""

    def test_rejects_invalid_timestamp_with_row_number(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_path = Path(temporary_directory) / "registros.csv"
            input_path.write_text(
                "fecha_hora,ip,usuario,resultado\n"
                "ayer,198.51.100.24,demo,fallido\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(LogDataError, "Fila 2: fecha_hora"):
                load_failed_attempts(input_path)

    def test_filters_inclusively_and_counts_each_result(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_path = Path(temporary_directory) / "registros.csv"
            input_path.write_text(
                "fecha_hora,ip,usuario,resultado\n"
                "2026-11-29 23:59:00,198.51.100.24,demo,fallido\n"
                "2026-11-30 00:00:00,198.51.100.24,demo,fallido\n"
                "2026-12-01 23:59:00,203.0.113.8,demo,exitoso\n"
                "2026-12-02 00:00:00,203.0.113.8,demo,fallido\n",
                encoding="utf-8",
            )

            data = load_log_data(
                input_path,
                start_date=date(2026, 11, 30),
                end_date=date(2026, 12, 1),
            )

        self.assertEqual(data.total_records, 2)
        self.assertEqual(data.failed_records, 1)
        self.assertEqual(data.successful_records, 1)
        self.assertEqual(len(data.failed_by_ip), 1)

    def test_accepts_header_only_csv_as_empty_input(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_path = Path(temporary_directory) / "vacio.csv"
            input_path.write_text(
                "fecha_hora,ip,usuario,resultado\n",
                encoding="utf-8",
            )

            data = load_log_data(input_path)

        self.assertEqual(data.total_records, 0)
        self.assertEqual(data.failed_records, 0)
        self.assertEqual(data.successful_records, 0)
        self.assertEqual(data.failed_by_ip, {})

    def test_rejects_unexpected_headers(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_path = Path(temporary_directory) / "encabezados.csv"
            input_path.write_text("fecha,ip,usuario,resultado\n", encoding="utf-8")

            with self.assertRaisesRegex(LogDataError, "columnas deben ser exactamente"):
                load_log_data(input_path)

    def test_rejects_incomplete_row_with_row_number(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            input_path = Path(temporary_directory) / "incompleto.csv"
            input_path.write_text(
                "fecha_hora,ip,usuario,resultado\n"
                "2026-11-30 09:00:00,198.51.100.24,demo\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(LogDataError, "Fila 2: cantidad incorrecta"):
                load_log_data(input_path)


class CommandLineTests(unittest.TestCase):
    """Prueba la experiencia completa desde los argumentos de terminal."""

    def test_custom_options_write_csv_html_and_print_summary(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            folder = Path(temporary_directory)
            input_path = folder / "registros.csv"
            csv_path = folder / "alertas.csv"
            html_path = folder / "informe.html"
            input_path.write_text(
                "fecha_hora,ip,usuario,resultado\n"
                "2026-11-29 23:59:00,198.51.100.24,demo,fallido\n"
                "2026-11-30 09:00:00,198.51.100.24,demo,fallido\n"
                "2026-11-30 09:02:00,198.51.100.24,demo,fallido\n"
                "2026-11-30 09:05:00,198.51.100.24,demo,fallido\n",
                encoding="utf-8",
            )
            terminal_output = StringIO()

            with redirect_stdout(terminal_output):
                result = main(
                    [
                        str(input_path),
                        str(csv_path),
                        "--umbral",
                        "3",
                        "--ventana-minutos",
                        "5",
                        "--desde",
                        "2026-11-30",
                        "--hasta",
                        "2026-11-30",
                        "--html",
                        str(html_path),
                    ]
                )

            with csv_path.open(encoding="utf-8", newline="") as csv_file:
                csv_rows = list(csv.reader(csv_file))
            report = html_path.read_text(encoding="utf-8")

        self.assertEqual(result, 0)
        self.assertEqual(len(csv_rows), 2)
        self.assertIn("Registros analizados: 3", terminal_output.getvalue())
        self.assertIn("Alertas detectadas: 1", terminal_output.getvalue())
        self.assertIn("intentos fallidos en 5 minutos", report)
        self.assertIn("198.51.100.24", report)
        self.assertIn("class=\"bar\"", report)

    def test_missing_input_returns_clear_error(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            missing_path = Path(temporary_directory) / "no-existe.csv"
            output_path = Path(temporary_directory) / "alertas.csv"
            error_output = StringIO()

            with redirect_stderr(error_output):
                result = main([str(missing_path), str(output_path)])

        self.assertEqual(result, 1)
        self.assertIn("no se encontró el archivo", error_output.getvalue())

    def test_writes_header_when_there_are_no_alerts(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "alertas.csv"
            html_path = Path(temporary_directory) / "informe.html"
            write_input = Path(temporary_directory) / "entrada.csv"
            write_input.write_text(
                "fecha_hora,ip,usuario,resultado\n"
                "2026-11-30 09:00:00,198.51.100.24,demo,exitoso\n",
                encoding="utf-8",
            )

            result = main([str(write_input), str(output_path), "--html", str(html_path)])

            with output_path.open(encoding="utf-8", newline="") as output_file:
                rows = list(csv.reader(output_file))
            report = html_path.read_text(encoding="utf-8")

        self.assertEqual(result, 0)
        self.assertEqual(
            rows,
            [["ip", "intentos_fallidos", "intervalo_inicio", "intervalo_fin"]],
        )
        self.assertIn("No se detectaron alertas para graficar", report)

    def test_chart_explains_when_there_are_no_alerts(self):
        self.assertIn("No se detectaron alertas", build_chart([]))


if __name__ == "__main__":
    unittest.main()
