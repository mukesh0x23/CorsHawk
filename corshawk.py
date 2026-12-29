
#!/usr/bin/env python3
"""
CorsHawk - CORS Security Assessment Tool
Developed by Mukesh
Authorized security testing only.
"""

import argparse
import sys
import time
from urllib.parse import urlparse

import httpx
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.align import Align
from rich.rule import Rule


# ==========================================================
# CONFIGURATION
# ==========================================================

console = Console()

VERSION = "1.0.0"

PROBE_ORIGINS = [
    "https://corshawk-probe.invalid",
    "https://sub.corshawk-probe.invalid",
    "null",
]


# ==========================================================
# BANNER
# ==========================================================

def show_banner():

    banner = r"""
   ______                      __  __awk
  / ____/___  _________  _____/ /_/ /__
 / /   / __ \/ ___/ __ \/ ___/ __/ //_/
/ /___/ /_/ / /  / /_/ / /__/ /_/ ,<
\____/\____/_/   \____/\___/\__/_/|_|

       C O R S   S E C U R I T Y   S C A N N E R
"""

    console.print(
        Panel(
            Align.center(
                Text.from_markup(
                    f"[bold cyan]{banner}[/bold cyan]\n"
                    "[bold white]CORS Security Assessment Framework[/bold white]\n"
                    "[bright_black]Discover | Analyze | Verify[/bright_black]\n\n"
                    "[bold magenta]DEVELOPED BY MUKESH.A[/bold magenta]\n"
                    f"[bright_black]Version {VERSION}[/bright_black]"
                )
            ),
            border_style="bright_blue",
            box=box.DOUBLE,
            padding=(1, 2),
        )
    )


# ==========================================================
# URL VALIDATION
# ==========================================================

def validate_url(url):

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("Invalid target URL.")

    if parsed.username or parsed.password:
        raise ValueError("Credentials inside URLs are not supported.")

    return url


# ==========================================================
# HTTP CLIENT
# ==========================================================

def create_client(timeout):

    return httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        verify=True,
        trust_env=True,
        headers={
            "User-Agent": f"CorsHawk/{VERSION}",
            "Accept": "*/*",
        },
    )


# ==========================================================
# HEADER EXTRACTION
# ==========================================================

def get_cors_headers(response):

    headers = response.headers

    return {
        "allow_origin": headers.get("access-control-allow-origin", "Not present"),
        "allow_credentials": headers.get(
            "access-control-allow-credentials", "Not present"
        ),
        "allow_methods": headers.get(
            "access-control-allow-methods", "Not present"
        ),
        "allow_headers": headers.get(
            "access-control-allow-headers", "Not present"
        ),
        "expose_headers": headers.get(
            "access-control-expose-headers", "Not present"
        ),
        "max_age": headers.get(
            "access-control-max-age", "Not present"
        ),
        "vary": headers.get("vary", "Not present"),
    }


# ==========================================================
# SCAN RESULT STORAGE
# ==========================================================

class ScanResults:

    def __init__(self):

        self.requests = []
        self.findings = []
        self.errors = []

    def add_request(self, name, response, elapsed):

        self.requests.append({
            "name": name,
            "status": response.status_code,
            "elapsed": elapsed,
            "headers": get_cors_headers(response),
        })

    def add_finding(self, severity, title, evidence, description):

        self.findings.append({
            "severity": severity,
            "title": title,
            "evidence": evidence,
            "description": description,
        })


# ==========================================================
# REQUEST FUNCTION
# ==========================================================

def send_request(client, url, method="GET", headers=None):

    start = time.perf_counter()

    response = client.request(
        method,
        url,
        headers=headers or {},
    )

    elapsed = (time.perf_counter() - start) * 1000

    return response, elapsed


# ==========================================================
# CORS ANALYSIS
# ==========================================================

def analyze_response(result, response, origin, label):

    headers = get_cors_headers(response)

    allow_origin = headers["allow_origin"]
    allow_credentials = headers["allow_credentials"].lower()

    # Wildcard origin
    if allow_origin == "*":

        result.add_finding(
            "INFO",
            "Wildcard CORS Origin",
            f"Access-Control-Allow-Origin: {allow_origin}",
            "The server allows cross-origin access from any origin. "
            "Review whether the endpoint exposes sensitive data."
        )

        if allow_credentials == "true":

            result.add_finding(
                "INFO",
                "Wildcard with Credentials Header",
                "ACAO: * and ACAC: true",
                "Browsers do not permit credentialed CORS access with "
                "a wildcard origin. This combination is not proof "
                "of credential theft."
            )

    # Origin reflection
    elif allow_origin == origin and origin != "null":

        if allow_credentials == "true":

            result.add_finding(
                "HIGH CANDIDATE",
                "Untrusted Origin Reflection with Credentials",
                f"Origin: {origin} | ACAO: {allow_origin} | ACAC: true",
                "The server reflected an untrusted test origin and "
                "allowed credentials. Verify browser-based access "
                "and sensitive response data before confirming impact."
            )

        else:

            result.add_finding(
                "MEDIUM CANDIDATE",
                "Untrusted Origin Reflection",
                f"Origin: {origin} | ACAO: {allow_origin}",
                "The server reflected an untrusted test origin. "
                "Check whether sensitive information is accessible."
            )

    # Null origin
    elif allow_origin == "null":

        if allow_credentials == "true":

            result.add_finding(
                "HIGH CANDIDATE",
                "Null Origin Allowed with Credentials",
                "ACAO: null | ACAC: true",
                "The server permits the null origin with credentials. "
                "Further browser-based impact verification is required."
            )

        else:

            result.add_finding(
                "MEDIUM CANDIDATE",
                "Null Origin Allowed",
                "ACAO: null",
                "The server permits the null origin. Determine whether "
                "this creates a meaningful cross-origin data exposure."
            )


# ==========================================================
# DISPLAY REQUEST TABLE
# ==========================================================

def show_request_table(results):

    table = Table(
        title="HTTP REQUEST SUMMARY",
        box=box.ROUNDED,
        border_style="cyan",
        expand=True,
    )

    table.add_column("TEST", style="white")
    table.add_column("STATUS", justify="center")
    table.add_column("TIME", justify="right")
    table.add_column("ACAO", overflow="fold")

    for request in results.requests:

        status = request["status"]

        if 200 <= status < 300:
            status_text = f"[bold green]{status}[/bold green]"
        elif 300 <= status < 400:
            status_text = f"[yellow]{status}[/yellow]"
        elif status >= 400:
            status_text = f"[bold red]{status}[/bold red]"
        else:
            status_text = str(status)

        acao = request["headers"]["allow_origin"]

        table.add_row(
            request["name"],
            status_text,
            f"{request['elapsed']:.2f} ms",
            acao,
        )

    console.print(table)


# ==========================================================
# DISPLAY CORS DETAILS
# ==========================================================

def show_cors_details(response):

    headers = get_cors_headers(response)

    table = Table(
        title="CORS RESPONSE HEADERS",
        box=box.SIMPLE_HEAVY,
        border_style="bright_blue",
        expand=True,
    )

    table.add_column("HEADER", style="cyan")
    table.add_column("VALUE", style="white", overflow="fold")

    names = {
        "allow_origin": "Access-Control-Allow-Origin",
        "allow_credentials": "Access-Control-Allow-Credentials",
        "allow_methods": "Access-Control-Allow-Methods",
        "allow_headers": "Access-Control-Allow-Headers",
        "expose_headers": "Access-Control-Expose-Headers",
        "max_age": "Access-Control-Max-Age",
        "vary": "Vary",
    }

    for key, value in headers.items():

        color = "green" if value != "Not present" else "bright_black"

        table.add_row(
            names[key],
            f"[{color}]{value}[/{color}]"
        )

    console.print(table)


# ==========================================================
# FINDINGS DISPLAY
# ==========================================================

def show_findings(results):

    console.print()
    console.print(Rule("[bold cyan]SECURITY FINDINGS[/bold cyan]"))

    if not results.findings:

        console.print(
            Panel(
                "[bold green]No suspicious CORS behavior detected "
                "by the current probes.[/bold green]\n"
                "[yellow]This does not prove the target is secure.[/yellow]",
                border_style="green",
            )
        )
        return

    table = Table(
        box=box.ROUNDED,
        border_style="bright_magenta",
        expand=True,
    )

    table.add_column("SEVERITY", width=16)
    table.add_column("FINDING", width=35)
    table.add_column("EVIDENCE", overflow="fold")
    table.add_column("DETAILS", overflow="fold")

    for finding in results.findings:

        severity = finding["severity"]

        if severity == "HIGH CANDIDATE":
            color = "bold red"
        elif severity == "MEDIUM CANDIDATE":
            color = "bold yellow"
        else:
            color = "cyan"

        table.add_row(
            f"[{color}]{severity}[/{color}]",
            finding["title"],
            finding["evidence"],
            finding["description"],
        )

    console.print(table)


# ==========================================================
# MAIN SCANNER
# ==========================================================

def scan_target(url, timeout):

    results = ScanResults()

    console.print()
    console.print(
        Panel(
            f"[bold white]TARGET:[/bold white] [cyan]{url}[/cyan]\n"
            f"[bold white]TIMEOUT:[/bold white] {timeout} seconds\n"
            "[bold white]MODE:[/bold white] Safe unauthenticated assessment",
            title="[bold green]SCAN CONFIGURATION[/bold green]",
            border_style="green",
        )
    )

    try:

        with create_client(timeout) as client:

            baseline_response = None

            # Baseline request
            with Progress(
                SpinnerColumn(style="cyan"),
                TextColumn("[bold cyan]{task.description}"),
                BarColumn(),
                TimeElapsedColumn(),
                console=console,
            ) as progress:

                task = progress.add_task(
                    "Running CORS security tests...",
                    total=4,
                )

                baseline_response, elapsed = send_request(
                    client,
                    url,
                    "GET",
                )

                results.add_request(
                    "Baseline GET",
                    baseline_response,
                    elapsed,
                )

                progress.advance(task)

                # Test untrusted origins
                for origin in PROBE_ORIGINS:

                    response, elapsed = send_request(
                        client,
                        url,
                        "GET",
                        headers={"Origin": origin},
                    )

                    results.add_request(
                        f"GET: {origin}",
                        response,
                        elapsed,
                    )

                    analyze_response(
                        results,
                        response,
                        origin,
                        origin,
                    )

                    progress.advance(task)

            # Preflight request
            preflight_headers = {
                "Origin": "https://corshawk-probe.invalid",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "x-corshawk-test",
            }

            try:

                response, elapsed = send_request(
                    client,
                    url,
                    "OPTIONS",
                    headers=preflight_headers,
                )

                results.add_request(
                    "OPTIONS Preflight",
                    response,
                    elapsed,
                )

            except httpx.HTTPError as error:

                results.errors.append(
                    f"Preflight request failed: {error}"
                )

    except httpx.HTTPError as error:

        console.print(
            Panel(
                f"[bold red]HTTP request failed[/bold red]\n{error}",
                border_style="red",
            )
        )
        return

    except Exception as error:

        console.print(f"[bold red]Unexpected error: {error}[/bold red]")
        return

    # Results
    console.print()
    console.print(Rule("[bold green]SCAN RESULTS[/bold green]"))

    show_request_table(results)

    if baseline_response is not None:
        show_cors_details(baseline_response)

    show_findings(results)

    if results.errors:

        console.print(
            Panel(
                "\n".join(results.errors),
                title="REQUEST ERRORS",
                border_style="red",
            )
        )

    console.print()
    console.print(
        Panel(
            "[bold cyan]CorsHawk assessment completed.[/bold cyan]\n"
            "[bright_black]Candidate findings require manual validation. "
            "No automated scan can prove browser impact from headers alone.[/bright_black]",
            border_style="bright_blue",
        )
    )


# ==========================================================
# CLI ARGUMENTS
# ==========================================================

def main():

    parser = argparse.ArgumentParser(
        description="CorsHawk - CORS Security Assessment Tool"
    )

    parser.add_argument(
        "-u",
        "--url",
        help="Target URL (authorized testing only)",
    )

    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=10,
        help="HTTP timeout in seconds (default: 10)",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"CorsHawk {VERSION}",
    )

    args = parser.parse_args()

    show_banner()

    if args.timeout <= 0:
        parser.error("Timeout must be greater than zero.")

    if not args.url:

        console.print(
            "[yellow]Example: python corshawk.py -u https://example.com[/yellow]"
        )
        return

    try:
        target = validate_url(args.url)
    except ValueError as error:
        console.print(f"[bold red]Invalid target: {error}[/bold red]")
        return

    console.print(
        Panel(
            "[bold yellow]Authorization required[/bold yellow]\n"
            "Only scan websites you own or have explicit permission to test.",
            border_style="yellow",
        )
    )

    answer = console.input(
        "[bold cyan]Do you have permission to test this target? (yes/no): [/bold cyan]"
    )

    if answer.strip().lower() != "yes":

        console.print("[bold red]Scan cancelled.[/bold red]")
        return

    scan_target(target, args.timeout)


if __name__ == "__main__":
    main()
