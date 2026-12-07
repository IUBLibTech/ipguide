import time
from .ipguide import IPGuide

def main():
    start = time.time()
    x = IPGuide("/tmp/network.csv")
    print(f"Loaded database in {time.time() - start:0.3f} seconds.")
    for ip in ('127.0.0.3', '129.79.1.1', '140.182.77.16', '199.167.64.1', '223.255.236.1',
               '12.0.0.1', '192.168.0.3', '::1', '2001:18e8::1:2:3'):
        start = time.time()
        y = x.find_network(ip)
        print(f"{time.time() - start:0.6f}:  {ip} -> {y}")

    print(x.find_asn(87))


if __name__ == "__main__":
    main()