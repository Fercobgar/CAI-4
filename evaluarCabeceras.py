import argparse
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import Parser
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
from typing import Iterable


PHISHING_THRESHOLD = 6


@dataclass
class RuleResult:
    rule_id: str
    points: int
    triggered: bool
    explanation: str


@dataclass
class AnalysisResult:
    score: int
    verdict: str
    rules: list[RuleResult]


def parse_message(raw_message: str):
    return Parser(policy=policy.default).parsestr(raw_message)


def extract_addresses(header_value: str | None) -> list[str]:
    if not header_value:
        return []
    return [address.lower() for _, address in getaddresses([header_value]) if address]


def extract_domain(address: str | None) -> str:
    if not address or "@" not in address:
        return ""
    return address.rsplit("@", 1)[-1].lower().strip()


def get_auth_results(message) -> str:
    values = message.get_all("Authentication-Results", [])
    return " ".join(values).lower()


def auth_result_state(auth_results: str, mechanism: str) -> str:
    match = re.search(rf"{re.escape(mechanism)}=(pass|fail|softfail|neutral|none|temperror|permerror)", auth_results)
    return match.group(1) if match else "missing"


def extract_received_ips(message) -> list[str]:
    ips: list[str] = []
    for header in message.get_all("Received", []):
        ips.extend(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", header))
    return ips


def has_non_public_ip(ip_values: Iterable[str]) -> bool:
    for ip_value in ip_values:
        try:
            if not ipaddress.ip_address(ip_value).is_global:
                return True
        except ValueError:
            continue
    return False


def message_id_domain(message_id: str | None) -> str:
    if not message_id:
        return ""
    match = re.search(r"@([^>]+)>?$", message_id.strip())
    return match.group(1).lower() if match else ""


def parse_date_header(raw_date: str | None) -> datetime | None:
    if not raw_date:
        return None
    try:
        parsed = parsedate_to_datetime(raw_date)
    except (TypeError, ValueError, IndexError):
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def evaluate_rules(raw_message: str, reference_time: datetime | None = None) -> AnalysisResult:
    message = parse_message(raw_message)
    auth_results = get_auth_results(message)

    from_address = extract_addresses(message.get("From"))
    reply_to = extract_addresses(message.get("Reply-To"))
    return_path = extract_addresses(message.get("Return-Path"))
    sender = extract_addresses(message.get("Sender"))

    from_domain = extract_domain(from_address[0] if from_address else None)
    reply_to_domain = extract_domain(reply_to[0] if reply_to else None)
    return_path_domain = extract_domain(return_path[0] if return_path else None)
    sender_domain = extract_domain(sender[0] if sender else None)
    msg_id_domain = message_id_domain(message.get("Message-ID"))

    received_ips = extract_received_ips(message)
    date_value = parse_date_header(message.get("Date"))
    now = reference_time or datetime.now(timezone.utc)

    rules: list[RuleResult] = []

    spf_state = auth_result_state(auth_results, "spf")
    rules.append(
        RuleResult(
            "R1",
            2,
            spf_state in {"fail", "softfail", "temperror", "permerror"},
            f"SPF={spf_state}",
        )
    )

    dkim_state = auth_result_state(auth_results, "dkim")
    rules.append(
        RuleResult(
            "R2",
            3,
            dkim_state in {"fail", "temperror", "permerror"} or dkim_state == "missing",
            f"DKIM={dkim_state}",
        )
    )

    dmarc_state = auth_result_state(auth_results, "dmarc")
    rules.append(
        RuleResult(
            "R3",
            3,
            dmarc_state in {"fail", "temperror", "permerror"} or dmarc_state == "missing",
            f"DMARC={dmarc_state}",
        )
    )

    rules.append(
        RuleResult(
            "R4",
            3,
            bool(from_domain and return_path_domain and from_domain != return_path_domain),
            f"From={from_domain or '-'} vs Return-Path={return_path_domain or '-'}",
        )
    )

    rules.append(
        RuleResult(
            "R5",
            2,
            bool(from_domain and reply_to_domain and from_domain != reply_to_domain),
            f"From={from_domain or '-'} vs Reply-To={reply_to_domain or '-'}",
        )
    )

    rules.append(
        RuleResult(
            "R6",
            2,
            has_non_public_ip(received_ips),
            "IPs Received=" + (", ".join(received_ips[:4]) if received_ips else "none"),
        )
    )

    rules.append(
        RuleResult(
            "R7",
            1,
            bool(from_domain and msg_id_domain and from_domain != msg_id_domain),
            f"From={from_domain or '-'} vs Message-ID={msg_id_domain or '-'}",
        )
    )

    anomalous_date = False
    if date_value is None:
        anomalous_date = True
        date_explanation = "Date header missing or invalid"
    else:
        delta = abs(now - date_value.astimezone(timezone.utc))
        anomalous_date = delta > timedelta(days=3)
        date_explanation = f"Date={date_value.isoformat()} delta={delta}"
    rules.append(RuleResult("R8", 1, anomalous_date, date_explanation))

    content_type = (message.get_content_type() or "").lower()
    transfer_encoding = (message.get("Content-Transfer-Encoding") or "").lower()
    rules.append(
        RuleResult(
            "R9",
            2,
            content_type == "text/html" or transfer_encoding == "base64",
            f"Content-Type={content_type or '-'} / CTE={transfer_encoding or '-'}",
        )
    )

    rules.append(
        RuleResult(
            "R10",
            1,
            bool(from_domain and sender_domain and from_domain != sender_domain),
            f"From={from_domain or '-'} vs Sender={sender_domain or '-'}",
        )
    )

    score = sum(rule.points for rule in rules if rule.triggered)
    if score >= PHISHING_THRESHOLD:
        verdict = "Alto riesgo: posible phishing"
    elif score >= 3:
        verdict = "Riesgo medio: revisar manualmente"
    else:
        verdict = "Bajo riesgo: mensaje probablemente legitimo"

    return AnalysisResult(score=score, verdict=verdict, rules=rules)


def print_analysis(result: AnalysisResult) -> None:
    print(f"Puntuacion total: {result.score}")
    print(f"Veredicto: {result.verdict}")
    print("Reglas activadas:")
    triggered = [rule for rule in result.rules if rule.triggered]
    if not triggered:
        print("  Ninguna")
        return
    for rule in triggered:
        print(f"  - {rule.rule_id} (+{rule.points}): {rule.explanation}")


def load_dataset(dataset_path: Path) -> list[dict]:
    raw = dataset_path.read_text(encoding="utf-8")
    if dataset_path.suffix.lower() == ".jsonl":
        return [json.loads(line) for line in raw.splitlines() if line.strip()]
    return json.loads(raw)


def normalize_label(label: str | int | bool) -> bool:
    if isinstance(label, bool):
        return label
    if isinstance(label, int):
        return bool(label)
    return str(label).strip().lower() in {"phishing", "fraude", "malicioso", "1", "true", "yes"}


def iter_dataset_messages(entries: Iterable[dict], base_dir: Path) -> Iterable[tuple[bool, str]]:
    for entry in entries:
        label = normalize_label(entry["label"])
        if "raw" in entry:
            yield label, entry["raw"]
            continue
        if "path" in entry:
            message_path = (base_dir / entry["path"]).resolve()
            yield label, message_path.read_text(encoding="utf-8")
            continue
        raise ValueError("Cada entrada del dataset debe incluir 'raw' o 'path'.")


def evaluate_dataset(entries: Iterable[tuple[bool, str]]) -> dict[str, float | int]:
    tp = fp = tn = fn = 0
    for is_phishing, raw_message in entries:
        predicted_phishing = evaluate_rules(raw_message).score >= PHISHING_THRESHOLD
        if predicted_phishing and is_phishing:
            tp += 1
        elif predicted_phishing and not is_phishing:
            fp += 1
        elif not predicted_phishing and not is_phishing:
            tn += 1
        else:
            fn += 1

    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    accuracy = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "fpr": fpr,
        "fnr": fnr,
        "recall": recall,
        "precision": precision,
        "accuracy": accuracy,
    }


def print_metrics(metrics: dict[str, float | int]) -> None:
    print("Resultados de evaluacion")
    print(f"TP={metrics['tp']} FP={metrics['fp']} TN={metrics['tn']} FN={metrics['fn']}")
    print(f"FPR={metrics['fpr']:.2%}")
    print(f"FNR={metrics['fnr']:.2%}")
    print(f"Recall={metrics['recall']:.2%}")
    print(f"Precision={metrics['precision']:.2%}")
    print(f"Accuracy={metrics['accuracy']:.2%}")
    print("Importante: estas metricas dependen completamente del dataset etiquetado utilizado.")


def build_demo_dataset(samples_per_class: int = 50) -> list[tuple[bool, str]]:
    legit_template = """From: Equipo Soporte <soporte@empresa.es>
Return-Path: <notificaciones@empresa.es>
Reply-To: soporte@empresa.es
Sender: soporte@empresa.es
Message-ID: <notif-{i}@empresa.es>
Date: Mon, 16 Mar 2026 09:{minute:02d}:00 +0100
Authentication-Results: mx.empresa.es; spf=pass smtp.mailfrom=empresa.es; dkim=pass header.d=empresa.es; dmarc=pass action=none
Received: from smtp.empresa.es (198.51.100.{host})
Content-Type: text/plain; charset="utf-8"

Buenos dias, este es un aviso interno.
"""

    phishing_template = """From: Banco Seguro <alertas@bancoseguro.com>
Return-Path: <promo@mailer-desconocido.ru>
Reply-To: urgencias@soporte-reset.com
Sender: rebotes@bulk-send.biz
Message-ID: <campaign-{i}@tracking-click.net>
Date: Tue, 25 Feb 2026 03:{minute:02d}:00 +0000
Authentication-Results: filtro.universidad.es; spf=fail smtp.mailfrom=mailer-desconocido.ru; dkim=fail header.d=bancoseguro.com; dmarc=fail action=quarantine
Received: from relay.fake (10.0.0.{host})
Content-Type: text/html; charset="utf-8"
Content-Transfer-Encoding: base64

<html><body><p>Verifique su cuenta.</p><img src="https://tracker.bad/pixel/{i}" width="1" height="1"></body></html>
"""

    dataset: list[tuple[bool, str]] = []
    for i in range(samples_per_class):
        dataset.append((False, legit_template.format(i=i, minute=i % 60, host=10 + (i % 20))))
        dataset.append((True, phishing_template.format(i=i, minute=i % 60, host=50 + (i % 20))))
    return dataset


def main() -> None:
    parser = argparse.ArgumentParser(description="Analizador heuristico de phishing basado solo en cabeceras RFC822.")
    parser.add_argument("message_path", nargs="?", help="Ruta al correo completo o a las cabeceras en formato RFC822.")
    parser.add_argument("--dataset", help="Ruta a un dataset JSON o JSONL con campos 'label' y 'raw' o 'path'.")
    parser.add_argument(
        "--demo-metrics",
        action="store_true",
        help="Ejecuta una evaluacion sobre un dataset sintetico, solo como demostracion del calculo de metricas.",
    )
    args = parser.parse_args()

    if args.dataset:
        dataset_path = Path(args.dataset)
        entries = load_dataset(dataset_path)
        metrics = evaluate_dataset(iter_dataset_messages(entries, dataset_path.parent))
        print_metrics(metrics)
        return

    if args.demo_metrics:
        metrics = evaluate_dataset(build_demo_dataset())
        print_metrics(metrics)
        print("Nota: estas metricas proceden de un dataset sintetico de demostracion.")
        return

    if not args.message_path:
        parser.error("Debes indicar una ruta de correo, --dataset o --demo-metrics.")

    message_path = Path(args.message_path)
    raw_message = message_path.read_text(encoding="utf-8")
    result = evaluate_rules(raw_message)
    print_analysis(result)


if __name__ == "__main__":
    main()
