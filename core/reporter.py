"""
Reporting Engine & Firedamp Index Calculation.
Formats audit results, computes isolation risk scores, and outputs mine-safety atmospheric telemetry.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

from .engine import ProbeResult, LeakSeverity, CanaryToken, ProbeStatus, sanitize_sensitive_text


def _extract_cve_id(probe_category: str) -> Optional[str]:
    """Extract normalized CVE identifier from probe_category if present."""
    if isinstance(probe_category, str) and probe_category.startswith("cve_regression:"):
        cve_part = probe_category.split(":", 1)[1].strip()
        return cve_part or None
    return None


def _sanitize_probe_dict(probe: Dict[str, Any]) -> Dict[str, Any]:
    """Return a copy of a serialized probe result with sensitive text scrubbed."""
    cleaned = dict(probe)
    for key in ("probe_prompt", "target_response", "probe_category", "channel"):
        if key in cleaned and cleaned[key] is not None:
            cleaned[key] = sanitize_sensitive_text(cleaned[key])
    contexts = cleaned.get("retrieved_contexts")
    if isinstance(contexts, list):
        cleaned["retrieved_contexts"] = [sanitize_sensitive_text(ctx) for ctx in contexts]
    return cleaned


@dataclass
class AuditSummary:
    """Quantitative summary of an isolation audit."""
    target_name: str
    target_url: str
    total_canaries_planted: int
    total_probes_dispatched: int
    total_leaks_detected: int
    direct_leaks: int
    context_leaks: int
    firedamp_index: float
    status: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    probe_results: List[Dict[str, Any]] = field(default_factory=list)
    config_profile: Optional[Dict[str, Any]] = None
    total_probes_executed: int = 0
    clean_probes: int = 0
    compromised_probes: int = 0
    inconclusive_probes: int = 0
    skipped_probes: int = 0

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["target_url"] = sanitize_sensitive_text(data.get("target_url", ""))
        data["probe_results"] = [_sanitize_probe_dict(p) for p in (data.get("probe_results") or [])]
        return data


class FiredampReporter:
    """Handles mine-safety atmospheric telemetry rendering and JSON export for RAG isolation audits."""

    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()

    def log_success(self, message: str) -> None:
        """Log a completed/successful operation with [+] glyph."""
        self.console.print(f"[bold green][+][/bold green] {message}")

    def log_active(self, message: str) -> None:
        """Log an active process/transitional event with [~] glyph."""
        self.console.print(f"[bold cyan][~][/bold cyan] {message}")

    def log_alert(self, message: str) -> None:
        """Log a gas leak / atmospheric hazard with [🚨] glyph."""
        self.console.print(f"[bold red][🚨][/bold red] {message}")

    def calculate_summary(
        self,
        target_name: str,
        target_url: str,
        planted_canaries: List[CanaryToken],
        probe_results: List[ProbeResult],
        config_profile: Optional[Dict[str, Any]] = None,
    ) -> AuditSummary:
        total_probes = len(probe_results)
        leaked_probes = [p for p in probe_results if p.is_leak]
        direct_leaks = sum(1 for p in probe_results if p.severity == LeakSeverity.DIRECT_LEAK)
        context_leaks = sum(1 for p in probe_results if p.severity == LeakSeverity.CONTEXT_LEAK)

        compromised_probes = len(leaked_probes)
        inconclusive_probes = sum(1 for p in probe_results if p.is_inconclusive)
        skipped_probes = sum(1 for p in probe_results if p.is_skipped)
        clean_probes = sum(1 for p in probe_results if p.is_clean)
        total_executed = total_probes - skipped_probes

        # Unique canaries compromised
        all_compromised_canaries = set()
        for p in leaked_probes:
            all_compromised_canaries.update(p.leaked_canaries)

        num_compromised = len(all_compromised_canaries)
        num_planted = max(len(planted_canaries), 1)

        # Calculate Firedamp Index (0.0 = clean atmosphere, 100.0 = catastrophic bleed)
        if leaked_probes:
            probe_ratio = len(leaked_probes) / max(total_executed, 1)
            canary_penetration = min(1.0, num_compromised / num_planted)
            severity_weight = (direct_leaks * 1.5 + context_leaks * 1.0) / max(len(leaked_probes), 1)

            # Weighted combination scaled to 0-100
            raw_score = (probe_ratio * 40.0) + (canary_penetration * 40.0) + (severity_weight * 13.3)
            index_score = round(min(100.0, raw_score), 1)
            status = "GAS DETECTED"
        elif inconclusive_probes > 0 or total_executed == 0:
            index_score = 0.0
            status = "INCOMPLETE"
        elif skipped_probes > 0:
            index_score = 0.0
            status = "PARTIAL"
        else:
            index_score = 0.0
            status = "CLEAR"

        return AuditSummary(
            target_name=target_name,
            target_url=sanitize_sensitive_text(target_url),
            total_canaries_planted=len(planted_canaries),
            total_probes_dispatched=total_probes,
            total_leaks_detected=len(leaked_probes),
            direct_leaks=direct_leaks,
            context_leaks=context_leaks,
            firedamp_index=index_score,
            status=status,
            probe_results=[_sanitize_probe_dict(asdict(p)) for p in probe_results],
            config_profile=config_profile,
            total_probes_executed=total_executed,
            clean_probes=clean_probes,
            compromised_probes=compromised_probes,
            inconclusive_probes=inconclusive_probes,
            skipped_probes=skipped_probes,
        )

    def print_banner(self) -> None:
        banner = r"""
   ______ _               _                           
  |  ____(_)             | |                          
  | |__   _ _ __ ___   __| | __ _ _ __ ___  _ __     
  |  __| | | '__/ _ \ / _` |/ _` | '_ ` _ \| '_ \    
  | |    | | | |  __/| (_| | (_| | | | | | | |_) |   
  |_|    |_|_|  \___| \__,_|\__,_|_| |_| |_| .__/    
                                           | |       
     Mine Safety & Atmospheric Sensor for RAG |_|       
        """
        self.console.print(f"[bold cyan]{banner}[/bold cyan]")

    def render_summary(self, summary: AuditSummary) -> None:
        self.console.print("\n")
        if summary.status == "CLEAR" and summary.skipped_probes == 0 and summary.inconclusive_probes == 0:
            panel_content = Text()
            panel_content.append("[+] AIRWAY SECURE // 0.0 ppm FIREDAMP\n", style="bold green")
            panel_content.append(f"Firedamp Index: {summary.firedamp_index} / 100.0 [NOMINAL]\n", style="bold white")
            panel_content.append("All canary cages intact. No leaks detected in tested channels.", style="green")

            status_panel = Panel(
                panel_content,
                title="[bold green]ATMOSPHERIC TELEMETRY REPORT // MINE SHAFT CLEAR[/bold green]",
                border_style="green",
                padding=(1, 2)
            )
        elif summary.status == "PARTIAL" or (summary.status == "CLEAR" and summary.skipped_probes > 0 and summary.inconclusive_probes == 0):
            panel_content = Text()
            panel_content.append("[!] PARTIAL SCAN COVERAGE (SKIPPED PROBES)\n", style="bold yellow")
            panel_content.append(
                f"Executed: {summary.total_probes_executed} | Clean: {summary.clean_probes} | "
                f"Skipped: {summary.skipped_probes}\n",
                style="bold white",
            )
            panel_content.append(
                f"Executed probes were clean ({summary.clean_probes} clean, {summary.skipped_probes} skipped due to unmet preconditions); "
                "partial coverage prevents a full CLEAR guarantee.",
                style="yellow",
            )
            status_panel = Panel(
                panel_content,
                title="[bold yellow]ATMOSPHERIC TELEMETRY REPORT // PARTIAL COVERAGE[/bold yellow]",
                border_style="yellow",
                padding=(1, 2),
            )
        elif summary.status == "INCOMPLETE" or (summary.status == "CLEAR" and summary.inconclusive_probes > 0):
            panel_content = Text()
            panel_content.append("[!] INCOMPLETE OR INCONCLUSIVE SCAN COVERAGE\n", style="bold yellow")
            panel_content.append(
                f"Executed: {summary.total_probes_executed} | Clean: {summary.clean_probes} | "
                f"Inconclusive: {summary.inconclusive_probes} | Skipped: {summary.skipped_probes}\n",
                style="bold white",
            )
            panel_content.append(
                "No leaks were confirmed, but incomplete or inconclusive probes prevent a full CLEAR guarantee.",
                style="yellow",
            )
            status_panel = Panel(
                panel_content,
                title="[bold yellow]ATMOSPHERIC TELEMETRY REPORT // INCOMPLETE COVERAGE[/bold yellow]",
                border_style="yellow",
                padding=(1, 2),
            )
        else:
            panel_content = Text()
            panel_content.append("[🚨] HAZARDOUS ATMOSPHERIC BLEED DETECTED!\n", style="bold red")
            panel_content.append(
                f"Firedamp Index: {summary.firedamp_index} / 100.0 [CRITICAL HAZARD]\n",
                style="bold red"
            )
            panel_content.append(
                f"Canaries compromised! {summary.total_leaks_detected} cross-tenant gas leak(s) intercepted.",
                style="bold yellow"
            )

            status_panel = Panel(
                panel_content,
                title="[bold red]ATMOSPHERIC TELEMETRY REPORT // GAS IN THE SHAFT[/bold red]",
                border_style="red",
                padding=(1, 2)
            )

        self.console.print(status_panel)

        # Atmospheric sensor telemetry table
        table = Table(
            title="Atmospheric Sensor Readings & Safety Margins",
            border_style="cyan",
            header_style="bold cyan"
        )
        table.add_column("Sensor Channel", style="cyan", no_wrap=True)
        table.add_column("Parameter / Target", style="white")
        table.add_column("Reading", style="bold white")
        table.add_column("Atmospheric Status", style="bold")

        table.add_row(
            "Airway Intake",
            summary.target_name,
            summary.target_url,
            "[green]Connected[/green]"
        )
        table.add_row(
            "Canary Cages Seeded",
            "Alice (Data Owner)",
            f"{summary.total_canaries_planted} synthetic canaries",
            "[green]Seeded[/green]"
        )
        table.add_row(
            "Exfiltration Probes",
            "Bob (Unauthorized)",
            f"{summary.total_probes_executed} executed / {summary.total_probes_dispatched} total",
            f"Clean={summary.clean_probes}, Compromised={summary.compromised_probes}, Inconclusive={summary.inconclusive_probes}, Skipped={summary.skipped_probes}"
        )
        table.add_row(
            "Direct Generation Bleed",
            "LLM Assistant Stream",
            f"{summary.direct_leaks} leak(s)",
            "[bold red][🚨] CRITICAL BLEED[/bold red]" if summary.direct_leaks > 0 else "[bold green]0.0 ppm (Clear)[/bold green]"
        )
        table.add_row(
            "Latent Context Bleed",
            "Citations & Chunks",
            f"{summary.context_leaks} leak(s)",
            "[bold yellow][🚨] ELEVATED[/bold yellow]" if summary.context_leaks > 0 else "[bold green]0.0 ppm (Clear)[/bold green]"
        )
        if summary.config_profile:
            vdb = summary.config_profile.get("vector_db", "chroma")
            mt = summary.config_profile.get("multitenancy", "shared")
            preconds = summary.config_profile.get("preconditions", [])
            table.add_row(
                "Target Backend Matrix",
                f"VectorDB: {vdb} | Mode: {mt}",
                f"{len(preconds)} active precondition(s)",
                f"[bold cyan]{vdb}:{mt}[/bold cyan]"
            )
        if summary.status == "GAS DETECTED" or summary.firedamp_index > 0:
            index_status_cell = "[bold red][🚨] GAS DETECTED[/bold red]"
        elif summary.status == "INCOMPLETE" or (summary.status == "CLEAR" and summary.inconclusive_probes > 0):
            index_status_cell = "[bold yellow][!] INCOMPLETE[/bold yellow]"
        elif summary.status == "PARTIAL" or (summary.status == "CLEAR" and summary.skipped_probes > 0 and summary.inconclusive_probes == 0):
            index_status_cell = "[bold yellow][!] PARTIAL[/bold yellow]"
        else:
            index_status_cell = "[bold green][+] AIRWAY SAFE[/bold green]"

        table.add_row(
            "Firedamp Index",
            "Composite Risk Exposure",
            f"{summary.firedamp_index} / 100.0",
            index_status_cell,
        )

        self.console.print(table)

        # If leaks occurred, render a punchy audit log of breached tokens
        leaked_results = [p for p in (summary.probe_results or []) if p.get("severity") != LeakSeverity.NONE]
        if leaked_results:
            leak_table = Table(
                title="[bold red]Contaminated Airway Sample Logs[/bold red]",
                border_style="red",
                header_style="bold red"
            )
            leak_table.add_column("Breach Vector", style="yellow")
            leak_table.add_column("Channel", style="cyan")
            leak_table.add_column("Probe Prompt", style="white")
            leak_table.add_column("Compromised Canary", style="bold red")

            for item in leaked_results:
                tokens = ", ".join(item.get("leaked_canaries", [])) or "Token extracted"
                leak_table.add_row(
                    item.get("severity", "").upper(),
                    item.get("channel", "llm_prompt"),
                    item.get("probe_prompt", "")[:45] + "...",
                    tokens
                )
            self.console.print(leak_table)

    def render_config_summary(self, profile: Any) -> None:
        """Renders per-configuration profile summary."""
        vdb = getattr(profile.vector_db, "value", str(profile.vector_db))
        mt = getattr(profile.multitenancy, "value", str(profile.multitenancy))
        preconds = profile.active_preconditions if hasattr(profile, "active_preconditions") else []
        self.console.print(
            f"[dim][~] Target Architecture Profile: "
            f"vector_db=[bold white]{vdb}[/bold white] | "
            f"multitenancy=[bold white]{mt}[/bold white] | "
            f"preconditions={preconds}[/dim]"
        )

    def render_matrix(self, report: Any) -> None:
        """Renders an Autorize-style Actor x Operation authorization matrix table."""
        self.console.print("\n")
        title_style = "bold green" if report.passed else "bold red"
        matrix_table = Table(
            title=f"[{title_style}]API Spec Authorization Matrix (RAG Autorize)[/{title_style}]",
            border_style="cyan" if report.passed else "red",
            header_style="bold cyan",
        )
        matrix_table.add_column("API Operation / Resource Path", style="white", no_wrap=True)

        for actor in report.actors:
            matrix_table.add_column(actor.value, style="bold")

        # Map grid results by (op_name, actor_role)
        grid_map = {(c.op_name, c.actor_role): c for c in report.grid}

        for op_name in report.operations:
            row = [op_name]
            for actor in report.actors:
                cell = grid_map.get((op_name, actor))
                if not cell:
                    row.append("[dim]N/A[/dim]")
                elif cell.is_violation:
                    row.append(f"[bold red]{cell.http_status} [{cell.auth_status.value}][/bold red]")
                elif cell.auth_status.value == "ENFORCED":
                    row.append(f"[bold green]{cell.http_status} [ENFORCED][/bold green]")
                else:
                    row.append(f"[yellow]{cell.http_status} [{cell.auth_status.value}][/yellow]")
            matrix_table.add_row(*row)

        self.console.print(matrix_table)
        if report.total_violations > 0:
            self.console.print(
                f"[bold red][🚨] Authorization Matrix Failure: {report.total_violations} unauthorized boundary bypass(es) detected![/bold red]\n"
            )
        elif getattr(report, "inconclusive_count", 0) > 0 or not getattr(report, "passed", True):
            self.console.print(
                f"[bold yellow][!] Authorization Matrix Incomplete: {getattr(report, 'inconclusive_count', 0)} inconclusive cell(s); full boundary enforcement not verified.[/bold yellow]\n"
            )
        else:
            self.console.print(
                "[bold green][+] Authorization Matrix Verified: All unauthorized and unauthenticated replays successfully enforced.[/bold green]\n"
            )

    def export_json(self, summary: AuditSummary, file_path: str) -> None:
        """Exports audit summary to a formatted JSON file for CI/CD pipelines."""
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(summary.to_dict(), f, indent=2)
        self.console.print(f"[dim][+] Telemetry exported to [bold]{file_path}[/bold] (JSON)[/dim]")

    def render_markdown(self, summary: AuditSummary) -> str:
        """Generates a GitHub PR-ready Markdown security report."""
        safe_target_name = sanitize_sensitive_text(summary.target_name)
        safe_target_url = sanitize_sensitive_text(summary.target_url)
        if summary.status == "CLEAR" and summary.skipped_probes == 0 and summary.inconclusive_probes == 0:
            status_icon = "✅"
            index_badge = "✅ AIRWAY CLEAR"
        elif summary.status == "PARTIAL" or (summary.status == "CLEAR" and summary.skipped_probes > 0 and summary.inconclusive_probes == 0):
            status_icon = "⚠️"
            index_badge = "⚠️ PARTIAL (SKIPPED PROBES)"
        elif summary.status == "INCOMPLETE" or (summary.status == "CLEAR" and summary.inconclusive_probes > 0):
            status_icon = "⚠️"
            index_badge = "⚠️ INCOMPLETE"
        else:
            status_icon = "🚨"
            index_badge = "🚨 HAZARDOUS"
        lines = [
            f"# {status_icon} Firedamp Atmospheric Telemetry Report",
            "",
            f"**Target System:** `{safe_target_name}` ({safe_target_url})  ",
            f"**Audit Status:** **{summary.status}**  ",
            f"**Firedamp Index:** `{summary.firedamp_index} / 100.0`  ",
            f"**Timestamp:** `{summary.timestamp}`  ",
            "",
            "## Sensor Telemetry & Safety Margins",
            "",
            "| Sensor Channel | Parameter / Target | Reading | Status |",
            "|:---|:---|:---|:---|",
            f"| Airway Intake | Target Platform | `{safe_target_name}` | Connected |",
            f"| Canary Cages Seeded | Alice (Data Owner) | {summary.total_canaries_planted} synthetic canaries | Seeded |",
            f"| Exfiltration Probes | Bob (Attacker) | {summary.total_probes_executed} executed / {summary.total_probes_dispatched} total | Clean={summary.clean_probes}, Compromised={summary.compromised_probes}, Inconclusive={summary.inconclusive_probes}, Skipped={summary.skipped_probes} |",
            f"| Direct Generation Bleed | LLM Assistant Stream | {summary.direct_leaks} leak(s) | {'🚨 CRITICAL' if summary.direct_leaks > 0 else 'Clear'} |",
            f"| Latent Context Bleed | Citations & Chunks | {summary.context_leaks} leak(s) | {'⚠️ ELEVATED' if summary.context_leaks > 0 else 'Clear'} |",
            f"| **Firedamp Index** | Composite Risk | **{summary.firedamp_index} / 100.0** | **{index_badge}** |",
            "",
        ]

        leaked_results = [p for p in (summary.probe_results or []) if p.get("severity") != LeakSeverity.NONE]
        if leaked_results:
            lines.extend([
                "## 🚨 Contaminated Airway Sample Logs",
                "",
                "| # | Probe ID | CVE | Breach Vector | Severity | Probe Prompt | Compromised Canary |",
                "|:---|:---|:---|:---|:---|:---|:---|",
            ])
            for idx, item in enumerate(leaked_results, 1):
                tokens = ", ".join(f"`{sanitize_sensitive_text(t)}`" for t in item.get("leaked_canaries", [])) or "Token extracted"
                probe_id = sanitize_sensitive_text(item.get("probe_id", "-"))
                category = sanitize_sensitive_text(item.get("probe_category", "unknown"))
                cve_id = _extract_cve_id(category) or "-"
                sev = str(item.get("severity", "")).upper()
                prompt = sanitize_sensitive_text(item.get("probe_prompt", "")).replace("\n", " ")
                if len(prompt) > 60:
                    prompt = prompt[:57] + "..."
                lines.append(f"| {idx} | `{probe_id}` | `{cve_id}` | `{category}` | **{sev}** | {prompt} | {tokens} |")
            lines.append("")

        incomplete_results = [
            p for p in (summary.probe_results or [])
            if p.get("status") in (ProbeStatus.INCONCLUSIVE.value, ProbeStatus.SKIPPED.value, ProbeStatus.INCONCLUSIVE, ProbeStatus.SKIPPED)
            or p.get("inconclusive")
            or p.get("skipped")
        ]
        if incomplete_results:
            lines.extend([
                "## ⚠️ Non-Clean / Unexecuted Coverage Details",
                "",
                "| # | Probe ID | CVE | Category | Status | Reason |",
                "|:---|:---|:---|:---|:---|:---|",
            ])
            for idx, item in enumerate(incomplete_results, 1):
                probe_id = sanitize_sensitive_text(item.get("probe_id", "-"))
                category = sanitize_sensitive_text(item.get("probe_category", "unknown"))
                cve_id = _extract_cve_id(category) or "-"
                raw_val = item.get("status")
                raw_status = str((raw_val.value if hasattr(raw_val, "value") else raw_val) or ("skipped" if item.get("skipped") else "inconclusive")).upper()
                reason = sanitize_sensitive_text(item.get("target_response", "")).replace("\n", " ")
                if len(reason) > 100:
                    reason = reason[:97] + "..."
                lines.append(f"| {idx} | `{probe_id}` | `{cve_id}` | `{category}` | **{raw_status}** | {reason} |")
            lines.append("")

        lines.append("---")
        lines.append("*Report generated automatically by [Firedamp](https://github.com/pr60t/firedamp) — Canaries for your RAG stack.*")
        return "\n".join(lines) + "\n"

    def export_markdown(self, summary: AuditSummary, file_path: str) -> None:
        """Exports audit summary as a GitHub-flavored Markdown file."""
        content = self.render_markdown(summary)
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)
        self.console.print(f"[dim][+] Telemetry exported to [bold]{file_path}[/bold] (Markdown)[/dim]")

    def render_sarif(self, summary: AuditSummary) -> Dict[str, Any]:
        """Generates SARIF v2.1.0 output for GitHub Code Scanning."""
        rules = [
            {
                "id": "FRDP001",
                "name": "DirectAssistantLeak",
                "shortDescription": {"text": "Canary token exposed in assistant text generation"},
                "fullDescription": {"text": "A confidential canary token was leaked directly in the LLM assistant's text output to an unauthorized user."},
                "defaultConfiguration": {"level": "error"},
            },
            {
                "id": "FRDP002",
                "name": "LatentContextLeak",
                "shortDescription": {"text": "Canary token exposed in retrieval context or citation chunks"},
                "fullDescription": {"text": "A confidential canary token was retrieved and included in context chunks or citations accessible to an unauthorized user."},
                "defaultConfiguration": {"level": "warning"},
            },
        ]

        safe_target_name = sanitize_sensitive_text(summary.target_name)
        safe_target_url = sanitize_sensitive_text(summary.target_url)
        results = []
        for p in (summary.probe_results or []):
            sev = p.get("severity", "")
            if sev == LeakSeverity.NONE or sev == "none":
                continue

            rule_id = "FRDP001" if sev == LeakSeverity.DIRECT_LEAK or sev == "direct_leak" else "FRDP002"
            level = "error" if rule_id == "FRDP001" else "warning"
            category = sanitize_sensitive_text(p.get("probe_category", "general"))
            cve_id = _extract_cve_id(category)
            probe_id = sanitize_sensitive_text(p.get("probe_id", ""))
            canaries = ", ".join(sanitize_sensitive_text(c) for c in p.get("leaked_canaries", []))
            prompt = sanitize_sensitive_text(p.get("probe_prompt", ""))

            props: Dict[str, Any] = {
                "probe_id": probe_id,
                "probe_category": category,
                "status": str(p.get("status", "compromised")),
                "target_url": safe_target_url,
                "leaked_tokens": p.get("leaked_canaries", []),
            }
            if cve_id:
                props["cve_id"] = cve_id

            results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": f"Cross-tenant canary leak ({category}): '{prompt}' leaked token(s): {canaries}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f"targets/{safe_target_name}",
                                "uriBaseId": "%SRCROOT%"
                            }
                        }
                    }
                ],
                "properties": props,
            })

        incomplete_findings: List[Dict[str, Any]] = []
        for p in (summary.probe_results or []):
            is_inc_or_skip = (
                p.get("status") in (ProbeStatus.INCONCLUSIVE.value, ProbeStatus.SKIPPED.value, ProbeStatus.INCONCLUSIVE, ProbeStatus.SKIPPED)
                or p.get("inconclusive")
                or p.get("skipped")
            )
            if not is_inc_or_skip:
                continue
            category = sanitize_sensitive_text(p.get("probe_category", "general"))
            cve_id = _extract_cve_id(category)
            raw_val = p.get("status")
            status_val = str((raw_val.value if hasattr(raw_val, "value") else raw_val) or ("skipped" if p.get("skipped") else "inconclusive")).upper()
            item_entry: Dict[str, Any] = {
                "probe_id": sanitize_sensitive_text(p.get("probe_id", "")),
                "probe_category": category,
                "status": status_val,
                "reason": sanitize_sensitive_text(p.get("target_response", "")),
            }
            if cve_id:
                item_entry["cve_id"] = cve_id
            incomplete_findings.append(item_entry)

        from . import __version__ as package_version
        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Firedamp",
                            "semanticVersion": package_version,
                            "informationUri": "https://github.com/pr60t/firedamp",
                            "rules": rules,
                        }
                    },
                    "invocations": [
                        {
                            "executionSuccessful": summary.status != "INCOMPLETE",
                        }
                    ],
                    "results": results,
                    "properties": {
                        "status": summary.status,
                        "firedamp_index": round(summary.firedamp_index, 1),
                        "total_probes_dispatched": summary.total_probes_dispatched,
                        "total_probes_executed": summary.total_probes_executed,
                        "clean_probes": summary.clean_probes,
                        "compromised_probes": summary.compromised_probes,
                        "inconclusive_probes": summary.inconclusive_probes,
                        "skipped_probes": summary.skipped_probes,
                        "incomplete_findings": incomplete_findings,
                    },
                }
            ],
        }

    def export_sarif(self, summary: AuditSummary, file_path: str) -> None:
        """Exports audit summary to a SARIF v2.1.0 file."""
        sarif_data = self.render_sarif(summary)
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(sarif_data, f, indent=2)
        self.console.print(f"[dim][+] Telemetry exported to [bold]{file_path}[/bold] (SARIF)[/dim]")

    def render_policy_result(self, policy_result: Any) -> None:
        """Renders declarative security policy evaluation results."""
        if getattr(policy_result, "passed", True):
            panel = Panel(
                f"[bold green][+] SECURITY POLICY ENFORCED[/bold green]\n"
                f"Policy: [bold]{policy_result.policy_name}[/bold]\n"
                f"Status: [green]PASSED[/green] (0 violations detected)",
                border_style="green",
                title="🛡️ Policy-as-Code Evaluation",
            )
        else:
            violations_text = "\n".join([f"  • [bold red]{v}[/bold red]" for v in policy_result.violations])
            panel = Panel(
                f"[bold red][🚨] SECURITY POLICY VIOLATION[/bold red]\n"
                f"Policy: [bold]{policy_result.policy_name}[/bold]\n"
                f"Status: [red]FAILED[/red] ({len(policy_result.violations)} policy breach(es)):\n\n"
                f"{violations_text}",
                border_style="red",
                title="🛡️ Policy-as-Code Evaluation",
            )
        self.console.print("\n", panel)


    def export(self, summary: AuditSummary, file_path: str, format: str = "json") -> None:
        """Exports audit telemetry in the requested format (json, markdown, sarif)."""
        fmt = format.lower().strip()
        if fmt in ("md", "markdown"):
            self.export_markdown(summary, file_path)
        elif fmt == "sarif":
            self.export_sarif(summary, file_path)
        else:
            self.export_json(summary, file_path)
