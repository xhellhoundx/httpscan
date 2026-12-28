#!/usr/bin/env python3

banner=r'''  __  __     ______   ______   ______   ______     ______     ______     __   __    
 /\ \_\ \   /\__  _\ /\__  _\ /\  == \ /\  ___\   /\  ___\   /\  __ \   /\ "-.\ \   
 \ \  __ \  \/_/\ \/ \/_/\ \/ \ \  _-/ \ \___  \  \ \ \____  \ \  __ \  \ \ \-.  \  
  \ \_\ \_\    \ \_\    \ \_\  \ \_\    \/\_____\  \ \_____\  \ \_\ \_\  \ \_\\"\_\ 
   \/_/\/_/     \/_/     \/_/   \/_/     \/_____/   \/_____/   \/_/\/_/   \/_/ \/_/ 
'''

# Base modules
import argparse
import logging
import urllib3_future as urllib3
from browserforge.headers import HeaderGenerator

# Tool modules
import sys
import json
import signal
from pathlib import Path

# Plugins
from plugins.colors import Color
from parsers import *


# Exit flow
def sig_handler(sig, frame):
    print("\n Bye!")
    sys.exit()


# Parsing arguments on command line
def arg_parser() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="HTTP Scanner: scanner.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description='''
HTTP Scanner:
    Status Code, Headers, Methods (GET, POST, PUT)
DNS Records:
    A, AAAA, MX, NS, SOA

Make requests to any URL and get multiples results
Consults DNS records (basic ones)
Uses navigators "User-Agent" Header

MAIN FEATURE:
    'urllib3_future' (urllib3) uses CloudFlare as DNS resolver
    
Only for education, researching & investigation purposes, this tool DOES NOT enumerate servers, neither forces de servers to give another response that default one

NOTE: If you do not provide the protocol (HTTP, HTTPS) it will asume the DNS and will concatenate 'http://' as prefix
        ''',
        epilog='''
        examples:
        python3 scanner.py <example.com> [OPTS]
        ./scanner.py <example.com> [OPTS]

            Verbose:
        python3 scanner.py <example.com> [-v| -vv] (show headers)
            Verbose & DNS Resolution
        python3 scanner.py <example.com> [-v| -vv] --dns

            Use multples URLs:
        python3 scanner.py <url1 url2 url3> [OPTS]

            Redirects:
        python3 scanner.py <example.com> -r

            Timeout, redirect & retry connection:
        python3 scanner.py <example.com> --redirect --retry 3 --timeout 5
        '''
    )
    group = parser.add_mutually_exclusive_group(required=True)
    # URL
    group.add_argument(
        'urls', nargs='*', default=[], metavar="<example.com> or <url1 url2 urlN>",
        help="URL(s) to scan"
    )
    # Input File
    group.add_argument(
        '-l', '--list', dest='url_file', type=Path, metavar="FILE",
        help="File containing URLs, one per line"
    )
    # Output File
    parser.add_argument(
        '-o', '--output', dest='output', metavar="FILE",
        help="Output file (default format JSON)"
    )
    # Request VERB
    parser.add_argument(
      '-X', '--request-verb', dest="verb", action="store", type=str.upper, choices=('GET', 'POST', 'PUT'),
      default="GET", metavar="[GET|POST|PUT]", help="GET, POST, PUT (Default: GET)"
    )
    parser.add_argument(
        '-d', '--data', dest='data', type=read_data, metavar="DATA|@FILE",
        help="Write data in plaintext or pass in a file"
    )
    # Follow redirects
    parser.add_argument(
      '-r', '--redirect', dest="redirect",
      action="store_true", help="Acepts redirections (Default: False)"
    )
    # Browser headers
    parser.add_argument(
      '--browser', dest="browser",
      action="store_true", help="Use browser headers to make requests more authentic (Default: False)"
    )
    # Resolve DNS
    parser.add_argument(
      '--dns', dest="dns",
      action="store_true", help="Resolve Hosts DNS's (Default: False)"
    )
    # Insecure requests
    parser.add_argument(
      '-i', '--insecure', dest="insecure",
      action="store_true", help="Perform insecure requests"     
    )
    # Request timeout
    parser.add_argument(
      '--timeout', dest="timeout", type=int,
      default=10, help="Requests timeout"
    )
    # Max Retry
    parser.add_argument(
      '--retry', dest="retries", type=int,
      default=1, help="Set max retries for resquests (Default: 1; works only with '-r' argument)"
    )
    # Verbosity
    parser.add_argument(
      '-v', action='count', dest="verbosity",
      default=0, help="Increases output verbosity. Default: 0 (Max: 2)"
    )
    # Colors[no]
    parser.add_argument(
      '--no-color', dest="no_color",
      action="store_true", help="It does not color the output (Default: False)"
    )
    # Banner[no]
    parser.add_argument(
      '-nb', '--no-banner', dest="no_banner",
      action="store_true", help="Do not print banner (Default: False)"
    )

    return parser.parse_args()
   

# set verbosity
def logging_level(lvl: int) -> int:
    LOG_LEVEL = [logging.WARNING, logging.INFO, logging.DEBUG]
    return LOG_LEVEL[min(lvl, len(LOG_LEVEL) - 1)]


# Set browser headers
def set_browser_headers():
    return HeaderGenerator(
        browser = ('chrome', 'firefox', 'safari', 'edge'),
        os      = ('android', 'ios',  'linux', 'macos', 'windows'),
        device  = ('desktop', 'mobile'),
        locale  = ('en-US', 'en', 'de', 'es'),
    ).generate()

# Catches errors
def catcher(func):
    """
    This wrapper avoids program stops if an error occurs when
    requesting
    """
    def wrapper(self, url, *args, **kwargs):
        try:
            return func(self, url, *args, **kwargs)
        except Exception as e:
            reason = getattr(e, "reason", e)
            E = urllib3.exceptions

            if isinstance(reason, E.LocationParseError):
                return f"URL not found: {url}"
            if isinstance(reason, E.SSLError):
                return f"STOP! You are requesting an insecure URL {url}: (Use '--insecure' flag)"
            if isinstance(reason, E.NewConnectionError):
                return f"Unable to establish a connection with {url}"
            if isinstance(reason, E.ConnectTimeoutError):
                return f"Connection timeout: {url}"
            if isinstance(reason, E.ReadTimeoutError):
                return f"Server did not respond: {url}"
            if isinstance(reason, E.ConnectionError):
                if any(isinstance(arg, ConnectionResetError) for arg in reason.args):
                    return f"Connection reset by peer (RST): {url}"
                return f"Protocol Error at {url}: {reason}"
            return f"Error at {url}: {str(reason) if reason else str(E)}"


    return wrapper
 
# Core
class Request():
    # Stores response objects from URL list
    responses = dict()
   
    def __init__(
        self, urls: list,
        verb: str,
        redirect: bool,
        timeout: int,
        retries: int,
        output: str,
        data: dict | None = None,
        headers: dict | None = None,
        browser_headers: bool = False,
        res_dns: bool = False,
        insecure: bool = False
    ) -> None:
        # Self resolver
        self.DOH = ['https://1.1.1.1/dns-query', 'https://cloudflare-dns.com/dns-query']
        # Internals variables
        self.urls_dict  = normalize_url(urls)
        self.verb       = verb
        self.redirect   = redirect
        self.data       = data
        self.res_dns    = res_dns
        self.headers    = self.build_headers(headers, browser_headers)
        self.insecure   = insecure
        self.timeout    = timeout
        self.retries    = retries
        self.out_file   = output

        # Urllib3 configs
        # Retries
        """
        This class works with both '-r' and '--retry' arguments,
        '--retry' argument depends on '-r' to execute, if no value
        for '--retry' is given, the method waits the fallback
        """
        self.retry = urllib3.Retry(
            total=None, connect=self.retries, read=self.retries, redirect=5 
        ) if redirect else False
        # Timeouts
        self.timeouts = urllib3.Timeout(
            total=self.timeout,
            connect=self.timeout,
            read=self.timeout
        ) 
      
        self.cert_reqs = "CERT_REQUIRED"
        if self.insecure:
            self.cert_reqs = "CERT_NONE"
            urllib3.disable_warnings()


        self.http = urllib3.PoolManager(
            cert_reqs=self.cert_reqs,
            timeout=self.timeouts,
            resolver=[
                "doh+cloudflare://default/?timeout=5",
            ]
        )

        self.RECORDS = ("A", "AAAA", "MX", "NS", "SOA")
        self._cache = {}
        self.resolve_dns(
            list(self.urls_dict.values()),
            self.RECORDS if self.res_dns else (self.RECORDS[0:2])
        )

        self.urls_dict = {url: hostname for url, hostname in self.urls_dict.items() if not isinstance(self._cache[hostname], str)}

        self.make_request(
            urls=list(self.urls_dict.keys()),
            verb=self.verb,
            redirect=self.redirect,
            headers=self.headers,
            retries=self.retry,
            body=self.data
        )

        self.log_responses()

        if self.out_file:
            self.log_file()
   
    @classmethod
    def build_headers(cls, custom: dict | None, browser: bool):
        """
        Builds the request headers as an HTTPHeaderDict.
        Note: custom headers override the browser ones when both define the same key
        """
        final = urllib3.HTTPHeaderDict()
        if browser:
         for k, v in set_browser_headers().items():
            final[k] = v
        if custom:
         for k, v in custom.items():
            final[k] = v
        return final


    def resolve_dns(self, urls_list: list, records: tuple):
        #queries = dict()
        for hostname in urls_list:
            responses = list()
            if hostname not in self._cache.keys():
                for rec in records:
                        res = self.http.request(
                                'GET',
                                self.DOH[-1],
                                fields={
                                    "name": hostname,
                                    "type": rec 
                                },
                                headers={"accept": "application/dns-json"},
                                retries=1,
                                redirect=False
                        )

                        if res.status != 200:
                            #queries[hostname] = "NO RESPONSE"
                            self._cache[hostname] = "NO RESPONSE"
                            break

                        data = json.loads(res.data)
                        query_response = parse_dns_query(data)
                        if query_response == ['NXDOMAIN']:
                            self._cache[hostname] = "NXDOMAIN"
                            break
                            
                        responses.append(
                            { rec: query_response }
                        )

                        self._cache[hostname] = responses
        #return queries


    @catcher
    def _send(self, url, verb, redirect, header, retry, data) -> urllib3.response.HTTPResponse:
        return self.http.request(
            verb,
            url,
            redirect=redirect,
            headers=header,
            retries=retry,
            body=data
        )

    def make_request(
        self,
        urls: list,         # Target to scan
        verb: str,          # Class, list of urls, HTTP verb
        redirect: bool,     # redirections
        headers: urllib3.HTTPHeaderDict | None, # Data (body req), headers (headers req)
        retries=None,
        body=None          # For POST | PUT requests (NOT IMPLEMENTED)
    ) -> None:
        """
        Sends an HTTP request to each URL and stores [response, dns_result]
        in self.responses, keyed by URL. DNS is resolved only if dns_resolve is True.
        """
        for url in urls:
            if verb in ('POST', 'PUT'):
                headers = {
                    "Content-Type": content_type(body), **headers
                }

            self.responses[url] = self._send(url, verb, redirect, headers, retries, body)
         

    def log_file(self):
        data = list()

        for url, hostname in self.urls_dict.items():
            if not self._cache[hostname]:
                continue

            obj = dict()
            obj[url] = {
                "headers": self.responses[url].headers,
                "results": self._cache[hostname]
            }

            data.append(obj)

        try:
            with open(self.out_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=4, ensure_ascii=False, default=dict)
        except OSError as e:
            logging.warning(f"{Color.RED}[!]{Color.RESET} No se puede escribir{self.out_file}: {e.strerror}")


    def log_responses(self) -> None:
        MORE_THAN_ONE = True if len(self.responses) > 1 else False
        
        for url, responses in self.responses.items():
            if isinstance(responses, str):
                logging.warning(f"{Color.RED}[!]{Color.RESET} {responses}\n")
                continue

            current_host = self.urls_dict[url]

            logging.warning(f"[URL] {Color.CYAN}{url}{Color.RESET}")
            logging.warning(f"[STATUS] {Color.status_color(responses.status)}{responses.status}{Color.RESET}")
            headers = parse_dicts(responses.headers)
            logging.info(f"[HEADERS]\n{"\n".join(f'\t{Color.BOLD}{k}: {Color.YELLOW}{v}{Color.RESET}' for k,v in headers.items())}")

            if self.res_dns:
                records = self._cache[current_host]
                logging.warning(f"[DNS] {Color.ITALIC}{current_host}{Color.RESET}\b")
                for record in records:
                    for rec, values in record.items():
                        logging.warning(f"\t{rec}: {', '.join(val for val in values)}")

            print("\n" if MORE_THAN_ONE else "")
         

# Main Function
def main():

    args = arg_parser()

    # User colors choise
    if args.no_color:
        Color.disable()

    if not args.no_banner:
        print(f"\n{Color.BLUE}{banner}{Color.RESET}\n")

    # Logging messages levels
    """
    This section should receive many args from command line
    such as verbosity, output filename,...
    """
    log_level = logging_level(args.verbosity)
    logging.basicConfig(level=log_level, format='%(message)s')
    # The urllib3 module contain an logging instance, removing it
    logging.getLogger(urllib3.__name__).propagate = False
   
    if args.timeout == 0:
        # This is the quickest way to resolve the timeout 0 error
        args.timeout = 1
        logging.warning(f"{Color.ITALIC}Changing timeout to 1{Color.RESET}")


    if args.url_file:
        try:
            lines = args.url_file.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as e:
            print(f"\nCannot read {args.url_file}: {e}\n")
            sys.exit(1)

        args.urls = [l.strip() for l in lines if l.strip() and not l.startswith("#")]

        if len(args.urls) == 0:
            print(f"\nNo URL(s) found in: {args.url_file}\n")
            sys.exit(1)


    _req = Request(
        urls=args.urls, verb=args.verb, redirect=args.redirect, data=args.data,
        timeout=args.timeout, retries=args.retries,
        browser_headers=args.browser, res_dns=args.dns, insecure=args.insecure,
        output=args.output
    )


if __name__ == '__main__':
   
    signal.signal(signal.SIGINT, sig_handler)
    main()

