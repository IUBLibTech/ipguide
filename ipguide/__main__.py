import argparse
import time
from .ipguide import IPGuide
import logging
import ipaddress

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("database", help="Database to use")
    parser.add_argument('--debug', action='store_true', help="Turn on debugging")
    args = parser.parse_args()
    logging.getLogger().setLevel(logging.DEBUG if args.debug else logging.INFO)
    start = time.time()
    ipg = IPGuide(args.database)
    print(f"Loaded database in {time.time() - start:0.3f} seconds.")
    for ip in ('127.0.0.3', '129.79.1.1', '140.182.77.16', '199.167.64.1', '223.255.236.1',
               '12.0.0.1', '192.168.0.3'):
        start = time.time()
        y = ipg.find_asn(ip)
        print(f"{time.time() - start:0.6f}:  {ip} -> {y}")

    print("ASN lookup: ", ipg.lookup_asn(87))

    # test the get_networks functionality.
    nets = set()
    nets.update(ipg.get_networks( ['ASN:0', 'ASN:87', '129.79.1.1', '156.56.241.0/24'], as_ipnet=True))

    print("Raw get networks: ", sorted(nets))
    nets = set(ipaddress.collapse_addresses(nets))
    print("Collapsed networks: " , sorted(nets))

    print("Test against current block list on aardvark")
    stime = time.time()
    nets = ipg.get_networks([
      "35.160.0.0/12",
      "35.176.0.0/13",
      "35.152.0.0/13",
      "54.144.0.0/12",
      "54.216.0.0/14",
      "54.192.0.0/12",
      "54.220.0.0/15",
      "54.244.56.0/21",
    "ASN:132203",
      "47.80.0.0/13",
      "47.76.0.0/14",
      "47.74.0.0/15",
      "46.250.160.0/19",
      "asn:136907",
    "asn:9808",
    "asn:45102",
    "ASN:134963",
    "asn:16276",
          "69.176.80.0/20",
    "asn:13475", "asn:54046", "asn:146966", "asn:140293",
    "185.213.83.29",
    "asn:4837", "asn:17816", "asn:4808",
    "asn:134756",
    "asn:36352",
    "34.174.0.0/16",
    "asn:55967",
    "47.128.0.0/14",
    "asn:150436",
    "asn:4229",
    "asn:4788",
    ], as_ipnet=True)
    print(f"Time to load block list: {time.time() - stime}, Number of nets: {len(nets)}")
    stime = time.time()
    nets = list(ipaddress.collapse_addresses(nets))
    print(f"Time to collapse block list: {time.time() - stime}, Number of nets: {len(nets)}")

    print("Test against current block list on banana")
    stime = time.time()
    nets = ipg.get_networks([
        "ASN:45102", "ASN:16509", "ASN:55967", "ASN:9808", "ASN:4134", "ASN:4837",
        "ASN:17816", "ASN:4808", "ASN:24547", "ASN:45899", "45.32.99.125", "ASN:207990",
        "ASN:203020", "ASN:204287"
    ], as_ipnet=True)
    print(f"Time to load block list: {time.time() - stime}, Number of nets: {len(nets)}")
    stime = time.time()
    nets = list(ipaddress.collapse_addresses(nets))
    print(f"Time to collapse block list: {time.time() - stime}, Number of nets: {len(nets)}")


if __name__ == "__main__":
    main()