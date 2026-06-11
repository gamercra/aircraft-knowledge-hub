#!/usr/bin/env python3
"""
Web Security Header Checker - Educational Purpose
Learn about HTTP security headers and best practices
"""

import socket
import sys
import argparse
from urllib.parse import urlparse

class WebSecurityChecker:
    def __init__(self, timeout=5):
        self.timeout = timeout
    
    def get_headers(self, host, port=80, use_https=False):
        """
        Fetch HTTP headers from a web server
        Returns dictionary of headers
        """
        try:
            if use_https:
                import ssl
                context = ssl.create_default_context()
                sock = socket.create_connection((host, port), timeout=self.timeout)
                sock = context.wrap_socket(sock, server_hostname=host)
            else:
                sock = socket.create_connection((host, port), timeout=self.timeout)
            
            # Send HTTP GET request
            request = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            sock.sendall(request.encode())
            
            # Receive response
            response = b""
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                response += data
            
            sock.close()
            
            # Parse headers
            response_str = response.decode('utf-8', errors='ignore')
            header_section = response_str.split('\r\n\r\n')[0]
            lines = header_section.split('\r\n')
            
            headers = {}
            for line in lines[1:]:  # Skip status line
                if ':' in line:
                    key, value = line.split(':', 1)
                    headers[key.strip()] = value.strip()
            
            return headers
        except socket.timeout:
            print(f"✗ Connection timeout to {host}:{port}")
            return None
        except ConnectionRefusedError:
            print(f"✗ Connection refused by {host}:{port}")
            return None
        except Exception as e:
            print(f"✗ Error connecting to {host}: {str(e)}")
            return None
    
    def check_security_headers(self, headers):
        """
        Check for important security headers
        Returns results dictionary
        """
        important_headers = {
            'X-Content-Type-Options': {
                'description': 'Prevents MIME type sniffing',
                'expected': 'nosniff'
            },
            'X-Frame-Options': {
                'description': 'Prevents clickjacking attacks',
                'expected': 'DENY or SAMEORIGIN'
            },
            'Content-Security-Policy': {
                'description': 'Prevents XSS and injection attacks',
                'expected': 'Properly configured policy'
            },
            'Strict-Transport-Security': {
                'description': 'Forces HTTPS connections',
                'expected': 'max-age=...'
            },
            'X-XSS-Protection': {
                'description': 'Browser XSS protection',
                'expected': '1; mode=block'
            },
            'Referrer-Policy': {
                'description': 'Controls referrer information',
                'expected': 'strict-origin-when-cross-origin'
            }
        }
        
        print("\n" + "="*70)
        print("SECURITY HEADERS ANALYSIS")
        print("="*70 + "\n")
        
        found = 0
        missing = 0
        
        for header, info in important_headers.items():
            if header in headers:
                print(f"✓ {header}")
                print(f"  Description: {info['description']}")
                print(f"  Value: {headers[header]}\n")
                found += 1
            else:
                print(f"✗ {header} - MISSING")
                print(f"  Description: {info['description']}")
                print(f"  Expected: {info['expected']}\n")
                missing += 1
        
        print("="*70)
        print(f"Summary: {found} present, {missing} missing")
        print("="*70 + "\n")
        
        return found, missing
    
    def check_server_info(self, headers):
        """Check what server information is exposed"""
        print("="*70)
        print("SERVER INFORMATION EXPOSED")
        print("="*70 + "\n")
        
        exposed_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version', 'X-Runtime']
        
        exposed = False
        for header in exposed_headers:
            if header in headers:
                print(f"⚠️  {header}: {headers[header]}")
                print(f"   → Could leak sensitive version information!\n")
                exposed = True
        
        if not exposed:
            print("✓ No obvious server information exposed\n")
        
        print("="*70 + "\n")

def main():
    parser = argparse.ArgumentParser(
        description="Web Security Header Checker - Learn HTTP Security",
        epilog="⚠️  ONLY check websites you own or have permission to test!"
    )
    
    parser.add_argument('url', help='URL to check (e.g., http://localhost:8000 or https://example.com)')
    parser.add_argument('-t', '--timeout', 
                       help='Connection timeout in seconds (default: 5)',
                       type=float, default=5)
    
    args = parser.parse_args()
    
    # Parse URL
    parsed = urlparse(args.url if '://' in args.url else f'http://{args.url}')
    
    host = parsed.hostname or parsed.path.split('/')[0]
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    use_https = parsed.scheme == 'https'
    
    print("\n" + "="*70)
    print("WEB SECURITY HEADER CHECKER v1.0")
    print("Educational Tool for Web Security")
    print("="*70)
    print(f"\nTarget: {host}:{port}")
    print(f"Scheme: {'HTTPS' if use_https else 'HTTP'}\n")
    
    # Get headers
    checker = WebSecurityChecker(timeout=args.timeout)
    headers = checker.get_headers(host, port, use_https)
    
    if headers:
        # Check security headers
        found, missing = checker.check_security_headers(headers)
        
        # Check server info exposure
        checker.check_server_info(headers)
        
        # Recommendations
        print("="*70)
        print("RECOMMENDATIONS")
        print("="*70 + "\n")
        
        if missing > 0:
            print("Add these headers to improve security:\n")
            
            recommendations = [
                ("X-Content-Type-Options: nosniff", "Prevent MIME sniffing attacks"),
                ("X-Frame-Options: DENY", "Protect against clickjacking"),
                ("Content-Security-Policy: default-src 'self'", "Prevent XSS attacks"),
                ("Strict-Transport-Security: max-age=31536000", "Force HTTPS"),
                ("X-XSS-Protection: 1; mode=block", "Enable browser XSS protection"),
            ]
            
            for header, purpose in recommendations:
                print(f"  • {header}")
                print(f"    → {purpose}\n")
        
        print("Learn more: https://owasp.org/www-community/attacks/")
        print("\n" + "="*70 + "\n")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n✓ Check cancelled by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n✗ Error: {str(e)}")
        sys.exit(1)
