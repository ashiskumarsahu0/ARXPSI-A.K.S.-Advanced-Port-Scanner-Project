
from core.network_discovery import discover_networks
from core.host_discovery import discover_hosts
from rich.console import Console
from rich.table import Table

console = Console()


def main():
    console.print("\n[bold green]ARXPSI AUTOMATIC HOST DISCOVERY[/bold green]")

    networks = discover_networks()

    if not networks:
        console.print("[red]No active network detected.[/red]")
        return

    table = Table(title="Detected Networks")
    table.add_column("ID", style="cyan")
    table.add_column("Interface", style="green")
    table.add_column("IP Address")
    table.add_column("Network")

    for index, network in enumerate(networks, start=1):
        table.add_row(
            str(index),
            network["interface"],
            network["ip"],
            network["network"]
        )

    console.print(table)

    choice = console.input("Select network number: ")

    if not choice.isdigit():
        console.print("[red]Invalid selection.[/red]")
        return

    choice = int(choice)

    if not 1 <= choice <= len(networks):
        console.print("[red]Invalid network selection.[/red]")
        return

    selected_network = networks[choice - 1]["network"]

    console.print(
        f"\n[cyan]Discovering hosts in {selected_network}...[/cyan]"
    )

    hosts = discover_hosts(selected_network)

    results = Table(title="ARXPSI DISCOVERED HOSTS")
    results.add_column("IP ADDRESS", style="cyan")
    results.add_column("HOSTNAME", style="yellow")
    results.add_column("STATUS", style="green")

    for host in hosts:
        results.add_row(
            host["ip"],
            host["hostname"],
            host["status"]
        )

    console.print(results)
    console.print(f"\n[bold green]Active hosts found: {len(hosts)}[/bold green]")


if __name__ == "__main__":
    main()
