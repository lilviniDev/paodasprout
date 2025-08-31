#!/usr/bin/env python3
"""
Phase 1: Asynchronous Proxy Validator
Validates 27k proxies and filters working ones for reCAPTCHA testing.
"""

import asyncio
import aiohttp
import aiofiles
import json
import logging
import time
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass
from urllib.parse import urlparse
import re
from tqdm.asyncio import tqdm

@dataclass
class ProxyConfig:
    """Proxy configuration dataclass"""
    host: str
    port: int
    username: Optional[str] = None
    password: Optional[str] = None
    proxy_type: str = "unknown"  # datacenter, residential, mobile
    
    def to_aiohttp_format(self) -> str:
        """Convert to aiohttp proxy format"""
        if self.username and self.password:
            return f"http://{self.username}:{self.password}@{self.host}:{self.port}"
        return f"http://{self.host}:{self.port}"
    
    def to_playwright_format(self) -> Dict:
        """Convert to Playwright proxy format"""
        proxy_config = {
            "server": f"http://{self.host}:{self.port}"
        }
        if self.username and self.password:
            proxy_config.update({
                "username": self.username,
                "password": self.password
            })
        return proxy_config

class ProxyValidator:
    """Asynchronous proxy validation engine"""
    
    def __init__(self, 
                 max_concurrent: int = 50,
                 timeout: int = 10,
                 test_urls: List[str] = None):
        self.max_concurrent = max_concurrent
        self.timeout = timeout
        self.test_urls = test_urls or [
            "https://httpbin.org/ip",
            "https://icanhazip.com/",
            "https://api.ipify.org?format=json"
        ]
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.session = None
        
        # Results tracking
        self.results = {
            'total_tested': 0,
            'working_proxies': [],
            'failed_proxies': [],
            'validation_errors': []
        }
        
        # Setup logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('data/logs/proxy_validation.log'),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
    
    def parse_proxy_line(self, line: str) -> Optional[ProxyConfig]:
        """Parse various proxy formats"""
        line = line.strip()
        if not line or line.startswith('#'):
            return None
        
        try:
            # Format: host:port:username:password
            if line.count(':') == 3:
                parts = line.split(':')
                return ProxyConfig(
                    host=parts[0],
                    port=int(parts[1]),
                    username=parts[2],
                    password=parts[3],
                    proxy_type=self.classify_proxy_type(parts[0])
                )
            
            # Format: host:port
            elif line.count(':') == 1:
                host, port = line.split(':')
                return ProxyConfig(
                    host=host,
                    port=int(port),
                    proxy_type=self.classify_proxy_type(host)
                )
            
            # Format: username:password@host:port
            elif '@' in line:
                auth, server = line.split('@')
                username, password = auth.split(':')
                host, port = server.split(':')
                return ProxyConfig(
                    host=host,
                    port=int(port),
                    username=username,
                    password=password,
                    proxy_type=self.classify_proxy_type(host)
                )
            
        except (ValueError, IndexError) as e:
            self.logger.warning(f"Invalid proxy format: {line} - {e}")
            return None
        
        return None
    
    def classify_proxy_type(self, ip: str) -> str:
        """Basic proxy type classification based on IP patterns"""
        # Common datacenter IP ranges (simplified)
        datacenter_patterns = [
            r'^23\.', r'^45\.', r'^104\.', r'^107\.', r'^162\.', r'^172\.245\.',
            r'^185\.', r'^192\.74\.', r'^198\.', r'^199\.', r'^208\.', r'^209\.'
        ]
        
        for pattern in datacenter_patterns:
            if re.match(pattern, ip):
                return "datacenter"
        
        # If not clearly datacenter, assume residential (will be refined in analysis)
        return "residential"
    
    async def test_proxy_connectivity(self, proxy: ProxyConfig) -> Tuple[ProxyConfig, bool, Dict]:
        """Test proxy connectivity and response time"""
        async with self.semaphore:
            test_results = {
                'response_times': [],
                'successful_requests': 0,
                'total_requests': 0,
                'errors': []
            }
            
            try:
                connector = aiohttp.TCPConnector(limit=1, ttl_dns_cache=300)
                timeout = aiohttp.ClientTimeout(total=self.timeout)
                
                async with aiohttp.ClientSession(
                    connector=connector,
                    timeout=timeout
                ) as session:
                    
                    for test_url in self.test_urls:
                        test_results['total_requests'] += 1
                        
                        try:
                            start_time = time.time()
                            
                            async with session.get(
                                test_url,
                                proxy=proxy.to_aiohttp_format(),
                                headers={
                                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                                }
                            ) as response:
                                
                                if response.status == 200:
                                    response_time = time.time() - start_time
                                    test_results['response_times'].append(response_time)
                                    test_results['successful_requests'] += 1
                                    
                                    # Verify IP change (basic anonymity test)
                                    if 'ip' in test_url.lower() or 'ipify' in test_url:
                                        content = await response.text()
                                        # Basic validation that we got an IP response
                                        if re.search(r'\d+\.\d+\.\d+\.\d+', content):
                                            test_results['ip_verified'] = True
                                
                        except asyncio.TimeoutError:
                            test_results['errors'].append(f"Timeout for {test_url}")
                        except Exception as e:
                            test_results['errors'].append(f"Error for {test_url}: {str(e)}")
                    
                    # Proxy is considered working if at least 50% of requests succeed
                    success_rate = test_results['successful_requests'] / test_results['total_requests']
                    is_working = success_rate >= 0.5
                    
                    if is_working:
                        avg_response_time = sum(test_results['response_times']) / len(test_results['response_times'])
                        test_results['avg_response_time'] = avg_response_time
                    
                    return proxy, is_working, test_results
                    
            except Exception as e:
                test_results['errors'].append(f"Connection error: {str(e)}")
                return proxy, False, test_results
    
    async def validate_proxy_batch(self, proxies: List[ProxyConfig]) -> None:
        """Validate a batch of proxies asynchronously"""
        self.logger.info(f"Validating batch of {len(proxies)} proxies...")
        
        tasks = [self.test_proxy_connectivity(proxy) for proxy in proxies]
        
        # Use tqdm for progress tracking
        results = []
        for coro in tqdm.as_completed(tasks, desc="Validating proxies"):
            proxy, is_working, test_data = await coro
            
            self.results['total_tested'] += 1
            
            if is_working:
                proxy_result = {
                    'proxy': {
                        'host': proxy.host,
                        'port': proxy.port,
                        'username': proxy.username,
                        'password': proxy.password,
                        'type': proxy.proxy_type,
                        'playwright_config': proxy.to_playwright_format()
                    },
                    'validation': {
                        'avg_response_time': test_data.get('avg_response_time', 0),
                        'success_rate': test_data['successful_requests'] / test_data['total_requests'],
                        'verified_at': time.time()
                    }
                }
                self.results['working_proxies'].append(proxy_result)
                
            else:
                self.results['failed_proxies'].append({
                    'proxy': f"{proxy.host}:{proxy.port}",
                    'errors': test_data['errors']
                })
            
            # Log progress periodically
            if self.results['total_tested'] % 100 == 0:
                working_count = len(self.results['working_proxies'])
                success_rate = (working_count / self.results['total_tested']) * 100
                self.logger.info(f"Progress: {self.results['total_tested']} tested, "
                               f"{working_count} working ({success_rate:.1f}% success rate)")
    
    async def load_and_validate_proxies(self, proxy_file: str) -> None:
        """Load proxies from file and validate them"""
        self.logger.info(f"Loading proxies from {proxy_file}")
        
        proxies = []
        try:
            async with aiofiles.open(proxy_file, 'r') as f:
                async for line in f:
                    proxy = self.parse_proxy_line(line)
                    if proxy:
                        proxies.append(proxy)
                    
                    # Process in batches to avoid memory issues
                    if len(proxies) >= 1000:
                        await self.validate_proxy_batch(proxies)
                        proxies = []
                        
                        # Brief pause between batches
                        await asyncio.sleep(1)
                
                # Process remaining proxies
                if proxies:
                    await self.validate_proxy_batch(proxies)
                    
        except FileNotFoundError:
            self.logger.error(f"Proxy file not found: {proxy_file}")
            raise
        except Exception as e:
            self.logger.error(f"Error loading proxies: {e}")
            raise
    
    async def save_results(self, output_file: str) -> None:
        """Save validation results to JSON file"""
        self.logger.info(f"Saving {len(self.results['working_proxies'])} working proxies to {output_file}")
        
        # Add summary statistics
        summary = {
            'validation_summary': {
                'total_proxies_tested': self.results['total_tested'],
                'working_proxies': len(self.results['working_proxies']),
                'failed_proxies': len(self.results['failed_proxies']),
                'success_rate': (len(self.results['working_proxies']) / self.results['total_tested'] * 100) if self.results['total_tested'] > 0 else 0,
                'validation_timestamp': time.time()
            },
            'proxy_type_distribution': self.get_proxy_type_distribution(),
            'working_proxies': self.results['working_proxies']
        }
        
        async with aiofiles.open(output_file, 'w') as f:
            await f.write(json.dumps(summary, indent=2))
        
        self.logger.info(f"Results saved successfully. Success rate: {summary['validation_summary']['success_rate']:.1f}%")
    
    def get_proxy_type_distribution(self) -> Dict[str, int]:
        """Get distribution of proxy types"""
        distribution = {}
        for proxy_data in self.results['working_proxies']:
            proxy_type = proxy_data['proxy']['type']
            distribution[proxy_type] = distribution.get(proxy_type, 0) + 1
        return distribution

async def main():
    """Main execution function for proxy validation"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Phase 1: Proxy Validation")
    parser.add_argument('--input', '-i', default='data/input/proxies.txt',
                       help='Input proxy file')
    parser.add_argument('--output', '-o', default='data/output/validated_proxies.json',
                       help='Output validated proxies file')
    parser.add_argument('--concurrent', '-c', type=int, default=50,
                       help='Max concurrent connections')
    parser.add_argument('--timeout', '-t', type=int, default=10,
                       help='Timeout per proxy test')
    
    args = parser.parse_args()
    
    # Ensure output directory exists
    import os
    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    os.makedirs('data/logs', exist_ok=True)
    
    validator = ProxyValidator(
        max_concurrent=args.concurrent,
        timeout=args.timeout
    )
    
    try:
        print("🔍 Phase 1: Proxy Validation Starting...")
        print(f"📁 Input file: {args.input}")
        print(f"💾 Output file: {args.output}")
        print(f"🔄 Max concurrent: {args.concurrent}")
        print(f"⏱️  Timeout: {args.timeout}s")
        print()
        
        start_time = time.time()
        await validator.load_and_validate_proxies(args.input)
        await validator.save_results(args.output)
        
        elapsed = time.time() - start_time
        
        print(f"\n✅ Phase 1 Complete!")
        print(f"⏱️  Total time: {elapsed:.1f}s")
        print(f"📊 Results: {len(validator.results['working_proxies'])} working proxies")
        print(f"📈 Success rate: {(len(validator.results['working_proxies']) / validator.results['total_tested'] * 100):.1f}%")
        
        # Show proxy type distribution
        distribution = validator.get_proxy_type_distribution()
        print(f"📊 Proxy types: {distribution}")
        
    except Exception as e:
        print(f"❌ Phase 1 failed: {e}")
        raise

if __name__ == "__main__":
    asyncio.run(main())