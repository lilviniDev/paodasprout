#!/usr/bin/env python3
"""
Main Runner Script for reCAPTCHA v3 Proxy Analysis Project
Orchestrates all three phases of the analysis pipeline.
"""

import asyncio
import argparse
import os
import sys
import time
import json
from datetime import datetime
import logging

# Add src directory to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

from phase1_proxy_validator import ProxyValidator
from phase2_hybrid_tester import HybridTester
from phase3_analyzer import RecaptchaAnalyzer

class ProjectOrchestrator:
    """Main orchestrator for the entire reCAPTCHA analysis project"""
    
    def __init__(self):
        self.start_time = time.time()
        self.phase_results = {}
        
        # Setup logging
        os.makedirs('data/logs', exist_ok=True)
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('data/logs/project_orchestrator.log'),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
    
    def print_project_header(self):
        """Print project header and information"""
        print("=" * 100)
        print("🎯 RECAPTCHA v3 PROXY ANALYSIS PROJECT")
        print("=" * 100)
        print("📋 PROJECT PHASES:")
        print("   Phase 1: Proxy Validation (Async HTTP testing)")
        print("   Phase 2: Hybrid reCAPTCHA Testing (Playwright + CapSolver)")
        print("   Phase 3: Data Analysis & Reporting (Statistical analysis)")
        print()
        print("🏗️ TECHNICAL STACK:")
        print("   • Python 3.8+ with asyncio")
        print("   • Playwright for browser automation")
        print("   • CapSolver API for reCAPTCHA solving")
        print("   • Pandas/NumPy for data analysis")
        print("   • Matplotlib/Seaborn for visualization")
        print()
        print("💰 ESTIMATED COSTS:")
        print("   • CapSolver API: ~$0.003 per solve")
        print("   • Infrastructure: Minimal (local execution)")
        print()
        print("⚠️  ETHICAL CONSIDERATIONS:")
        print("   • Respects rate limits with random delays")
        print("   • Uses legitimate CapSolver service")
        print("   • For research/testing purposes only")
        print()
        print("🚀 STARTING PROJECT EXECUTION...")
        print("=" * 100)
        print()
    
    def validate_environment(self):
        """Validate project environment and dependencies"""
        self.logger.info("Validating project environment")
        
        # Check required directories
        required_dirs = ['data/input', 'data/output', 'data/logs']
        for directory in required_dirs:
            os.makedirs(directory, exist_ok=True)
        
        # Check for input proxy file
        proxy_file = 'data/input/proxies.txt'
        if not os.path.exists(proxy_file):
            self.logger.warning(f"Proxy file not found: {proxy_file}")
            print(f"⚠️  Warning: {proxy_file} not found!")
            print("   Please add your 27,000 proxies to this file (one per line)")
            print("   Supported formats:")
            print("     - host:port")
            print("     - host:port:username:password")
            print("     - username:password@host:port")
            return False
        
        # Check if dependencies are importable
        try:
            import playwright
            import aiohttp
            import pandas
            import matplotlib
            import seaborn
            self.logger.info("All required dependencies found")
            return True
        except ImportError as e:
            self.logger.error(f"Missing dependency: {e}")
            print(f"❌ Missing dependency: {e}")
            print("   Please run: pip install -r requirements.txt")
            return False
    
    async def run_phase1(self, args):
        """Execute Phase 1: Proxy Validation"""
        print("🔍 PHASE 1: PROXY VALIDATION")
        print("=" * 50)
        print("📝 Objective: Filter 27k proxies to find working ones")
        print("🔧 Method: Asynchronous HTTP connectivity testing")
        print()
        
        try:
            validator = ProxyValidator(
                max_concurrent=args.concurrent_validation,
                timeout=args.validation_timeout
            )
            
            start_time = time.time()
            await validator.load_and_validate_proxies('data/input/proxies.txt')
            await validator.save_results('data/output/validated_proxies.json')
            
            elapsed = time.time() - start_time
            
            self.phase_results['phase1'] = {
                'duration': elapsed,
                'total_tested': validator.results['total_tested'],
                'working_proxies': len(validator.results['working_proxies']),
                'success_rate': len(validator.results['working_proxies']) / validator.results['total_tested'] * 100 if validator.results['total_tested'] > 0 else 0,
                'proxy_distribution': validator.get_proxy_type_distribution()
            }
            
            print(f"✅ Phase 1 Complete!")
            print(f"   ⏱️  Duration: {elapsed:.1f}s")
            print(f"   📊 Results: {len(validator.results['working_proxies'])}/{validator.results['total_tested']} working")
            print(f"   📈 Success Rate: {self.phase_results['phase1']['success_rate']:.1f}%")
            print(f"   📊 Distribution: {self.phase_results['phase1']['proxy_distribution']}")
            print()
            
            return True
            
        except Exception as e:
            self.logger.error(f"Phase 1 failed: {e}")
            print(f"❌ Phase 1 failed: {e}")
            return False
    
    async def run_phase2(self, args):
        """Execute Phase 2: Hybrid reCAPTCHA Testing"""
        print("🧪 PHASE 2: HYBRID RECAPTCHA TESTING")
        print("=" * 50)
        print("📝 Objective: Test working proxies against reCAPTCHA v3")
        print("🔧 Method: Playwright browser automation + CapSolver API")
        print(f"💰 Estimated Cost: ${args.test_limit * 0.003:.2f}")
        print()
        
        if not args.capsolver_key:
            print("❌ CapSolver API key required for Phase 2")
            print("   Get your API key from: https://capsolver.com")
            print("   Use --capsolver-key parameter")
            return False
        
        try:
            # Load validated proxies
            with open('data/output/validated_proxies.json', 'r') as f:
                proxy_data = json.load(f)
                validated_proxies = proxy_data['working_proxies']
            
            # Apply limit if specified
            if args.test_limit:
                validated_proxies = validated_proxies[:args.test_limit]
                print(f"🔄 Testing limited to {len(validated_proxies)} proxies")
            
            tester = HybridTester(
                capsolver_api_key=args.capsolver_key,
                max_concurrent=args.concurrent_testing
            )
            
            start_time = time.time()
            await tester.run_batch_tests(validated_proxies)
            await tester.save_final_results('data/output/test_results.json')
            
            elapsed = time.time() - start_time
            
            self.phase_results['phase2'] = {
                'duration': elapsed,
                'total_tested': tester.stats['total_tested'],
                'successful_tests': tester.stats['successful_tests'],
                'success_rate': tester.stats['successful_tests'] / tester.stats['total_tested'] * 100 if tester.stats['total_tested'] > 0 else 0,
                'capsolver_calls': tester.stats['capsolver_calls'],
                'capsolver_success_rate': tester.stats['capsolver_successes'] / tester.stats['capsolver_calls'] * 100 if tester.stats['capsolver_calls'] > 0 else 0,
                'actual_cost': tester.stats['capsolver_calls'] * 0.003
            }
            
            print(f"✅ Phase 2 Complete!")
            print(f"   ⏱️  Duration: {elapsed:.1f}s")
            print(f"   📊 Results: {tester.stats['successful_tests']}/{tester.stats['total_tested']} successful")
            print(f"   📈 Success Rate: {self.phase_results['phase2']['success_rate']:.1f}%")
            print(f"   🧩 CapSolver Success: {self.phase_results['phase2']['capsolver_success_rate']:.1f}%")
            print(f"   💰 Actual Cost: ${self.phase_results['phase2']['actual_cost']:.2f}")
            print()
            
            return True
            
        except Exception as e:
            self.logger.error(f"Phase 2 failed: {e}")
            print(f"❌ Phase 2 failed: {e}")
            return False
    
    def run_phase3(self, args):
        """Execute Phase 3: Data Analysis"""
        print("📊 PHASE 3: DATA ANALYSIS & REPORTING")
        print("=" * 50)
        print("📝 Objective: Analyze results and generate comprehensive reports")
        print("🔧 Method: Statistical analysis with pandas and visualization")
        print()
        
        try:
            analyzer = RecaptchaAnalyzer('data/output/test_results.json')
            
            start_time = time.time()
            analyzer.export_results('data/output')
            
            elapsed = time.time() - start_time
            
            # Get key statistics
            basic_stats = analyzer.generate_basic_statistics()
            
            self.phase_results['phase3'] = {
                'duration': elapsed,
                'records_analyzed': len(analyzer.df),
                'successful_scores': basic_stats['score_statistics']['count'],
                'average_score': basic_stats['score_statistics']['mean'] if basic_stats['score_statistics']['count'] > 0 else None,
                'proxy_types_analyzed': len(basic_stats['proxy_type_distribution'])
            }
            
            print(f"✅ Phase 3 Complete!")
            print(f"   ⏱️  Duration: {elapsed:.1f}s")
            print(f"   📊 Records: {len(analyzer.df):,} analyzed")
            print(f"   📈 Scores: {basic_stats['score_statistics']['count']} successful")
            if basic_stats['score_statistics']['count'] > 0:
                print(f"   🎯 Average Score: {basic_stats['score_statistics']['mean']:.3f}")
            print(f"   📊 Proxy Types: {len(basic_stats['proxy_type_distribution'])} analyzed")
            print()
            
            return True
            
        except Exception as e:
            self.logger.error(f"Phase 3 failed: {e}")
            print(f"❌ Phase 3 failed: {e}")
            return False
    
    def generate_project_summary(self):
        """Generate final project summary"""
        total_duration = time.time() - self.start_time
        
        print("=" * 100)
        print("🏆