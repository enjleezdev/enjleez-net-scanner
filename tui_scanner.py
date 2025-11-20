#!/usr/bin/env python3
import scapy.all as scapy
from textual.app import App, ComposeResult
from textual.widgets import Header, Footer, Static, Button, DataTable, Label, Input
from textual.containers import Container, Vertical
from textual.screen import Screen, ModalScreen
from textual.binding import Binding
from rich.text import Text
import socket
from datetime import datetime

# ----------------------------------------------------------------------
# 1. Core Scanner Logic
# ----------------------------------------------------------------------

def discover_network(ip_range: str) -> list:
    """Performs an ARP scan to discover active hosts on the network."""
    try:
        arp_request = scapy.ARP(pdst=ip_range)
        broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
        arp_request_broadcast = broadcast / arp_request
        answered_list = scapy.srp(arp_request_broadcast, timeout=2, verbose=False)[0]
        
        clients = [{"ip": element[1].psrc, "mac": element[1].hwsrc} for element in answered_list]
        return clients
    except Exception:
        # This can happen if scapy doesn't have permissions or network is down
        return []

def scan_port(ip: str, port: int) -> bool:
    """Scans a single TCP port on a target IP."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        socket.setdefaulttimeout(0.5) # Timeout for the connection attempt
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0 # Returns True if port is open
    except socket.error:
        return False

# ----------------------------------------------------------------------
# 2. TUI Components
# ----------------------------------------------------------------------

class Banner(Static):
    """A custom widget for the ENJLEEZ banner."""
    def compose(self) -> ComposeResult:
        yield Label(Text.from_markup("[bold blue]E N J L E E Z[/] [bold yellow]Net-Scanner[/] v1.0", justify="center"))
        yield Label(Text.from_markup("[dim]Network Discovery and Port Scanning Tool[/]", justify="center"))

class ScanInput(ModalScreen):
    """A modal screen to get the network range from the user."""
    def __init__(self, prompt: str, placeholder: str, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.prompt = prompt
        self.placeholder = placeholder

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label(f"[bold]{self.prompt}[/]", classes="title")
            yield Input(placeholder=self.placeholder, id="net_input")
            yield Button("Start Scan", id="btn_start", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_start":
            value = self.query_one("#net_input", Input).value
            self.dismiss(value)

class MainScreen(Screen):
    """The main screen of the application."""
    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("s", "scan_network", "Scan Network"),
        Binding("p", "scan_ports", "Port Scan Target"),
    ]

    def compose(self) -> ComposeResult:
        yield Header()
        yield Footer()
        yield Banner(id="app-banner")
        
        with Container(id="app-body"):
            with Vertical(id="sidebar"):
                yield Label("[bold]Controls[/]")
                yield Button("Scan Network (S)", id="btn_scan_network", variant="primary")
                yield Button("Port Scan Target (P)", id="btn_port_scan", variant="default")
                yield Label("\n[bold]Status[/]")
                yield Static("Ready. Run with 'sudo' for best results.", id="status_message")

            with Vertical(id="main-content"):
                yield Label("[bold]Welcome to ENJLEEZ Net-Scanner[/]", classes="title")
                yield Static("Press 'Scan Network' to discover devices.", id="main_display")

    async def action_scan_network(self) -> None:
        """Action to discover hosts on the network."""
        def handle_scan_input(ip_range: str):
            if not ip_range:
                self.query_one("#status_message").update("Scan cancelled.")
                return
            
            self.query_one("#status_message").update(f"Scanning {ip_range}...")
            
            # Run the scan and store results
            self.app.scan_results = discover_network(ip_range)
            
            self.query_one("#status_message").update(f"[bold green]Scan Complete.[/] Found {len(self.app.scan_results)} devices.")
            self.display_scan_results()

        self.app.push_screen(ScanInput("Enter Network Range", "e.g., 192.168.1.1/24"), handle_scan_input)

    def display_scan_results(self):
        """Displays discovered hosts in a DataTable."""
        if not hasattr(self.app, 'scan_results') or not self.app.scan_results:
            self.query_one("#main_display").update("No active devices found.")
            return
            
        table = DataTable(id="scan_results_table")
        table.add_columns("IP Address", "MAC Address")
        for client in self.app.scan_results:
            table.add_row(client['ip'], client['mac'])
        
        self.query_one("#main_display").update(table)

    async def action_scan_ports(self) -> None:
        """Action to scan ports on a target IP."""
        def handle_port_scan_input(target_ip: str):
            if not target_ip:
                self.query_one("#status_message").update("Port scan cancelled.")
                return

            self.query_one("#status_message").update(f"Scanning ports on {target_ip}...")
            
            ports_to_scan = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389, 5900, 8080]
            open_ports = []
            
            # Display scanning progress
            table = DataTable(id="port_scan_table")
            table.add_columns("Port", "Status", "Service")
            self.query_one("#main_display").update(table)

            for port in ports_to_scan:
                self.query_one("#status_message").update(f"Scanning port {port} on {target_ip}...")
                if scan_port(target_ip, port):
                    try:
                        service = socket.getservbyport(port, 'tcp')
                    except OSError:
                        service = "Unknown"
                    open_ports.append({'port': port, 'service': service})
                    table.add_row(str(port), "[bold green]Open[/]", service)

            self.query_one("#status_message").update(f"[bold green]Port Scan Complete.[/] Found {len(open_ports)} open ports.")

        self.app.push_screen(ScanInput("Enter Target IP", "e.g., 192.168.1.1"), handle_port_scan_input)

    def action_quit(self) -> None:
        self.app.exit()

# ----------------------------------------------------------------------
# 3. Main Application
# ----------------------------------------------------------------------

class NetScannerApp(App):
    """The main Textual application for the network scanner."""
    
    CSS_PATH = "scanner.css" # External CSS file for cleaner code
    
    def on_mount(self) -> None:
        self.push_screen(MainScreen())

# ----------------------------------------------------------------------
# 4. Run the App
# ----------------------------------------------------------------------

if __name__ == "__main__":
    # Create the external CSS file
    css_code = """
    #app-body { layout: grid; grid-size: 4; grid-columns: 1fr 3fr; height: 100%; }
    #sidebar { background: #1E2D3B; padding: 1; border-right: solid #2C3E50; }
    #main-content { padding: 1 2; }
    .title { text-style: bold; text-align: center; margin-bottom: 1; }
    Banner { height: 5; content-align: center middle; background: #003366; color: white; }
    #dialog { width: 80%; height: auto; padding: 2; border: heavy $accent; background: $surface; align: center middle; }
    """
    with open("scanner.css", "w") as f:
        f.write(css_code)
        
    app = NetScannerApp()
    app.run()
