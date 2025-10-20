import whois
import datetime
import requests
import subprocess
from dnsdumpster.DNSDumpsterAPI import DNSDumpsterAPI

def get_crtsh(domain):
    url = f"https://crt.sh/?q={domain}&output=json"
    try:
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            return resp.json()
        else:
            return []
    except Exception as e:
        return []

def get_dnsdumpster(domain):
    try:
        results = DNSDumpsterAPI().search(domain)
        return results
    except Exception as e:
        return {}

def run_command(cmd):
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
        return result.stdout
    except Exception as e:
        return f"Error ejecutando '{cmd}': {e}"

def get_sublist3r(domain):
    try:
        from sublist3r import main as sublist3r_main
        subdomains = sublist3r_main(domain, 40, None, ports=None, silent=True, verbose=False, enable_bruteforce=False, engines=None)
        return "\n".join(subdomains)
    except Exception as e:
        return f"Error ejecutando sublist3r: {e}"

def get_dns_records(domain):
    records = {}
    # CNAME
    cname = run_command(f"host -t CNAME {domain}")
    records['CNAME'] = cname.strip()
    # AAAA
    aaaa = run_command(f"host -t AAAA {domain}")
    records['AAAA'] = aaaa.strip()
    # PTR (para la IP principal)
    ip = run_command(f"host {domain}")
    ip_line = [line for line in ip.splitlines() if "has address" in line]
    if ip_line:
        ip_addr = ip_line[0].split()[-1]
        ptr = run_command(f"host {ip_addr}")
        records['PTR'] = ptr.strip()
    else:
        records['PTR'] = "No IP encontrada para PTR"
    return records

def main():
    dominio = input("Introduce el dominio: ").strip()
    fecha_hora = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    nombre_archivo = f"{dominio}:{fecha_hora}.txt"

    info_whois = whois.whois(dominio)
    certificados = get_crtsh(dominio)
    dns_info = get_dnsdumpster(dominio)

    # Activas
    host_out = run_command(f"host {dominio}")
    nslookup_out = run_command(f"nslookup {dominio}")
    dnsrecon_out = run_command(f"dnsrecon -d {dominio} -t std")
    sublist3r_out = get_sublist3r(dominio)
    extra_dns = get_dns_records(dominio)

    with open(nombre_archivo, "w", encoding="utf-8") as f:
        f.write("=== WHOIS ===\n")
        f.write(str(info_whois) + "\n\n")
        f.write("=== crt.sh (Certificados) ===\n")
        serials = set()
        for cert in certificados:
            sn = cert.get('serial_number')
            if sn and sn not in serials:
                serials.add(sn)
                f.write(
                    f"CN: {cert.get('common_name')}\n"
                    f"Dominios: {cert.get('name_value')}\n"
                    f"Emisor: {cert.get('issuer_name')}\n"
                    f"Válido desde: {cert.get('not_before')} hasta: {cert.get('not_after')}\n"
                    "-----------------------------\n"
                )
        f.write("\n=== DNSDumpster (DNS Info) ===\n")
        if dns_info:
            for key, value in dns_info.items():
                f.write(f"{key}: {value}\n")
        else:
            f.write("No se encontraron datos DNS públicos.\n")

        f.write("\n=== HOST ===\n")
        f.write(host_out + "\n")

        f.write("\n=== NSLOOKUP ===\n")
        f.write(nslookup_out + "\n")

        f.write("\n=== DNSRECON ===\n")
        f.write(dnsrecon_out + "\n")

        f.write("\n=== SUBLIST3R ===\n")
        f.write(sublist3r_out + "\n")

        f.write("\n=== REGISTROS CNAME, AAAA, PTR ===\n")
        f.write(f"CNAME:\n{extra_dns['CNAME']}\n\n")
        f.write(f"AAAA:\n{extra_dns['AAAA']}\n\n")
        f.write(f"PTR:\n{extra_dns['PTR']}\n\n")

if __name__ == "__main__":
    main()