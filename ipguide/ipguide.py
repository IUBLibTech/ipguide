#!/bin/env python3

import csv
import logging
from pathlib import Path
import time
import pickle
import time
import subprocess
import radix
import logging
from tempfile import TemporaryDirectory
from ipaddress import IPv4Network, IPv4Address
from typing import Union

class IPGuide:
    """This is the main IPGuide Database"""
    def __init__(self, filename, max_age_days: float=7):
        """Initialize the ip.guide database.  Optionally download the data if needed, pickle it for
        faster future starts, and refresh it if it's too old"""
        self.filename = Path(filename)
        self.database = None  
        self.version = "0.4.0"
        self.date = None

        valid = False
        if self.filename.exists():
            # check to see if the filename can be loaded.
            try:
                self.load_database()
                age = (time.time() - self.database.get('update', 0)) / (24 * 3600)
                if age > max_age_days:
                    logging.warning(f"Database is {age} days old, should be less than {max_age_days}")
                else:
                    valid = True
            except Exception as e:
                logging.warning(f"Cannot load {self.filename}: {e}")

        if not valid:
            # we need to build the database anew.
            stime = time.time()
            self.build_database()
            logging.debug(f"Rebuild database in {time.time() - stime} seconds")


    def load_database(self):
        """Load the database data.  Use the pickled version if it's available"""
        if not self.filename.exists():
            raise FileNotFoundError(f"Cannot find the IPGuide source csv: {self.filename}")
        
        logging.debug("Loading pickled ip.guide data")
        with open(self.filename, "rb") as f:
            db = pickle.load(f)

        # check the version
        dbversion = db.get('version', None)
        if dbversion != self.version:            
            raise Exception(f"Version mismatch on database.  Got database version {dbversion}, expected {self.version}")
            
        self.database = db
            

    def build_database(self):
        "build a new database file"

        logging.info("Loading the source data from ip.guide")
        with TemporaryDirectory() as tmpdir:
            try:
                tmpfile = f"{tmpdir}/network.csv"
                logging.debug(f"Refreshing bulk IP Guide data into temp file: {tmpfile}")                
                subprocess.run(['curl', '-o', str(tmpfile), 'https://ip.guide/bulk/networks.csv'],
                                check=True)                
            except Exception as e:
                logging.exception(f"Can't refresh ip.guide data: {e}")
                raise

            logging.debug(f"Loading the ip.guide data from {tmpfile}")
            self.database = {'version': self.version,
                             'update': time.time(),
                             'network':radix.Radix(),
                             'asn': {},
                             'country': {}}

            with open(tmpfile, newline='') as cfile:
                reader = csv.reader(cfile)
                for row in reader:
                    if row[0] == 'network':
                        # this is the header, but we'll use this opportunity
                        # to include records for the private networks.                        
                        private = ['10.0.0.0/8', '127.0.0.0/8',
                                    '172.16.0.0/12', '192.168.0.0/16']
                        # IPv6: '::1/128', 'fc00::/7', 'fe80::/10'
                        for pnet in private:
                            rnode = self.database['network'].add(pnet)
                            rnode.data['data'] = (pnet, 0, '*')
                        self.database['asn'][0] = {
                            'name': 'Locally routed network',
                            'country': '*',
                            'networks': private,
                            'ipnetworks': []
                        }
                        self.database['country']['*'] = [0]
                        continue

                    asn = int(row[1])
                    rnode = self.database['network'].add(row[0])
                    rnode.data['data'] = (row[0], asn, row[3])
                    # we're going to go with IPv4 only (for now?)
                    if ':' not in row[0]:
                        if asn not in self.database['asn']:
                            self.database['asn'][asn] = {
                                'name': row[2],
                                'country': row[3],
                                'networks': [],
                                'ipnetworks': []
                            }                        
                        self.database['asn'][asn]['networks'].append(row[0])
                        if row[3] not in self.database['country']:
                            self.database['country'][row[3]] = []
                        self.database['country'][row[3]].append(asn)

        # fill in the ipnetworks field for all of our data.
        for data in self.database['asn'].values():
            for n in data['networks']:
                data['ipnetworks'].append(IPv4Network(n))

        # write the database to the disk        
        with open(self.filename, "wb") as f:
            pickle.dump(self.database, f)


    def find_asn(self, ip: Union[str, IPv4Address]):
        """Return the (CIDR, ASN, country) for the IP or None if it doesn't exist"""
        rnode = self.database['network'].search_best(str(ip))
        if rnode is None:
            return None
        else:
            return rnode.data['data']


    def lookup_asn(self, asn: int):
        """Return the information for an ASN, or None if it can't be found"""
        return self.database['asn'].get(asn, None)


    def asn_list_for_country(self, country: str):
        """Return a list of ASNs for the supplied country"""
        return self.database['country'].get(country, [])


    def networks_for_asn(self, asn: int, as_ipnet: bool=False):
        """Return a list of networks for the ASN, as strings or as IPv4Networks"""
        if asn not in self.database['asn']:
            return []
        else:
            return self.database['asn'][asn].get('ipnetworks' if as_ipnet else 'networks', [])


    def get_networks(self, spec: Union[list[str], str], as_ipnet: bool=False) -> list[Union[str, IPv4Network]]:
        """Get networks based on (an | a list of) IP or an ASN:id value.  
        If as_ipnet is set, return them as IPv4Network objects."""
        try:
            if not isinstance(spec, list):
                spec = [spec]
            res = []
            for s in spec:
                if s.startswith('ASN:') or s.startswith('asn:'):                    
                    asn = int(s.split(':')[1])
                    res.extend(self.networks_for_asn(asn, as_ipnet))
                else:
                    if as_ipnet:
                        res.append(IPv4Network(s))
                    else:
                        res.append(s)
            return res
        except Exception as e:
            logging.exception(f"Could not get networks for {spec}: {e}")
            return []


