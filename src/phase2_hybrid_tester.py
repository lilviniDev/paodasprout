#!/usr/bin/env python3
"""
Phase 2: Hybrid reCAPTCHA v3 Testing Engine
Combines Playwright browser automation with CapSolver API for reliable testing.
"""

import asyncio
import aiohttp
import aiofiles
import json
import logging
import time
import random
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass, asdict
import os
from datetime import datetime
from playwright.async_api import async_playwright, Browser, BrowserContext, Page
import requests
from tqdm.asyncio import tqdm

@dataclass
class TestResult:
    """Test result data structure"""
    proxy_host: str
    proxy_port: int
    proxy_type: str
    recaptcha_score: Optional[float]
    test_timestamp: float
    response_time: float
    success: bool
    error_message: Optional[str] = None
    browser_fingerprint: Optional[Dict] = None
    captcha_sitekey: Optional[str] = None
    page_action: Optional[str] = None

class CapSolverClient:
    """CapSolver API client for reCAPTCHA v3 solving"""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.base_url = "https://api.capsolver.com"
        self.session = requests.Session()
        
        # Setup logging
        self.logger = logging.getLogger(f"{__name__}.CapSolver")
    
    def create_task(self, site_key: str, page_url: str, page_action: str = "verify") -> Optional[str]:
        """Create reCAPTCHA v3 solving task"""
        payload = {
            "clientKey": self.api_key,
            "task": {
                "type": "ReCaptchaV3TaskProxyLess",
                "websiteURL": page_url,
                "websiteKey": site_key,
                "pageAction": page_action,
                "minScore": 0.3
            }
        }
        
        try:
            response = self.session.post(
                f"{self.base_url}/createTask",
                json=payload,
                timeout=30
            )
            
            if response.status_code == 200:
                result = response.json()
                if result.get("errorId") == 0:
                    return result.get("taskId")
                else:
                    self.logger.error(f"CapSolver task creation failed: {result.get('errorDescription')}")
            else:
                self.logger.error(f"CapSolver API error: HTTP {response.status_code}")
                
        except Exception as e:
            self.logger.error(f"CapSolver request error: {e}")
        
        return None
    
    def get_task_result(self, task_id: str, max_wait: int = 120) -> Optional[str]:
        """Get task result with polling"""
        payload = {
            "clientKey": self.api_key,
            "taskId": task_id
        }
        
        start_time = time.time()
        
        while time.time() - start_time < max_wait:
            try:
                response = self.session.post(
                    f"{self.base_url}/getTaskResult",
                    json=payload,
                    timeout=30
                )
                
                if response.status_code == 200:
                    result = response.json()
                    
                    if result.get("errorId") == 0:
                        status = result.get("status")
                        
                        if status == "ready":
                            return result.get("solution", {}).get("gRecaptchaResponse")
                        elif status == "processing":
                            # Wait before next poll
                            time.sleep(3)
                            continue
                        else:
                            self.logger.error(f"CapSolver task failed: {result}")
                            break
                    else:
                        self.logger.error(f"CapSolver result error: {result.get('errorDescription')}")
                        break
                else:
                    self.logger.error(f"CapSolver API error: HTTP {response.status_code}")
                    break
                    
            except Exception as e:
                self.logger.error(f"CapSolver polling error: {e}")
                break
                
            time.sleep(2)
        
        return None
    
    def solve_recaptcha_v3(self, site_key: str, page_url: str, page_action: str = "verify") -> Optional[str]:
        """Complete reCAPTCHA v3 solving process"""
        self.logger.info(f"Solving reCAPTCHA v3 for {page_url}")
        
        task_id = self.create_task(site_key, page_url, page_action)
        if not task_id:
            return None
        
        return self.get_task_result(task_id)

class HybridTester:
    """Hybrid testing engine combining browser automation with CapSolver"""
    
    def __init__(self, 
                 capsolver_api_key: str,
                 max_concurrent: int = 10,
                 target_url: str = "https://antcpt.com/score_detector/"):
        self.capsolver_api_key = capsolver_api_key
        self.max_concurrent = max_concurrent
        self.target_url = target_url
        self.semaphore = asyncio.Semaphore(max_concurrent)
        
        # Results tracking
        self.results: List[TestResult] = []
        self.stats = {
            'total_tested': 0,
            'successful_tests': 0,
            'failed_tests': 0,
            'capsolver_calls': 0,
            'capsolver_successes': 0
        }
        
        # Setup logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('data/logs/hybrid_testing.log'),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
        
        # CapSolver client
        self.capsolver = CapSolverClient(capsolver_api_key)
    
    async def setup_stealth_browser(self, playwright, proxy_config: Dict) -> Tuple[Browser, BrowserContext]:
        """Setup stealth browser with proxy"""
        # Launch browser with stealth settings
        browser = await playwright.chromium.launch(
            headless=True,
            proxy=proxy_config,
            args=[
                '--no-sandbox',
                '--disable-blink-features=AutomationControlled',
                '--disable-web-security',
                '--disable-features=VizDisplayCompositor',
                '--disable-background-timer-throttling',
                '--disable-backgrounding-occluded-windows',
                '--disable-renderer-backgrounding',
                '--disable-dev-shm-usage',
                '--disable-extensions',
                '--disable-plugins',
                '--disable-default-apps'
            ]
        )
        
        # Create context with stealth settings
        context = await browser.new_context(
            viewport={'width': 1920, 'height': 1080},
            user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            java_script_enabled=True,
            bypass_csp=True,
            ignore_https_errors=True
        )
        
        # Inject stealth scripts
        await context.add_init_script("""
        // Remove webdriver property
        delete navigator.__proto__.webdriver;
        delete navigator.webdriver;
        
        // Override plugins
        Object.defineProperty(navigator, 'plugins', {
            get: () => Array.from({length: 3}, (_, i) => ({
                name: `Plugin ${i}`,
                filename: `plugin${i}.dll`
            }))
        });
        
        // Override languages
        Object.defineProperty(navigator, 'languages', {
            get: () => ['en-US', 'en']
        });
        
        // Override hardwareConcurrency
        Object.defineProperty(navigator, 'hardwareConcurrency', {
            get: () => 8
        });
        
        // Override screen properties
        Object.defineProperty(screen, 'availWidth', {
            get: () => 1920
        });
        Object.defineProperty(screen, 'availHeight', {
            get: () => 1040
        });
        """)
        
        return browser, context
    
    async def extract_recaptcha_info(self, page: Page) -> Tuple[Optional[str], Optional[str]]:
        """Extract reCAPTCHA sitekey and page action from DOM"""
        try:
            # Wait for page to load
            await page.wait_for_load_state('networkidle', timeout=30000)
            
            # Look for reCAPTCHA v3 elements
            site_key = await page.evaluate("""
                () => {
                    // Common selectors for reCAPTCHA v3 site key
                    const selectors = [
                        '[data-sitekey]',
                        '[data-site-key]',
                        'div[class*="recaptcha"]',
                        'script[src*="recaptcha"]'
                    ];
                    
                    for (const selector of selectors) {
                        const element = document.querySelector(selector);
                        if (element) {
                            return element.getAttribute('data-sitekey') || 
                                   element.getAttribute('data-site-key');
                        }
                    }
                    
                    // Check script tags for site key
                    const scripts = document.querySelectorAll('script');
                    for (const script of scripts) {
                        const content = script.textContent || script.src;
                        const match = content.match(/['\"]([0-9A-Za-z_-]{40})['"]/);
                        if (match && match[1].length === 40) {
                            return match[1];
                        }
                    }
                    
                    return null;
                }
            """)
            
            # Extract page action
            page_action = await page.evaluate("""
                () => {
                    // Look for common page actions
                    const scripts = document.querySelectorAll('script');
                    for (const script of scripts) {
                        const content = script.textContent;
                        const actionMatch = content.match(/action['\s]*:['\s]*['"]([^'"]+)['"]/i);
                        if (actionMatch) {
                            return actionMatch[1];
                        }
                    }
                    return 'verify'; // Default action
                }
            """)
            
            return site_key, page_action or 'verify'
            
        except Exception as e:
            self.logger.error(f"Failed to extract reCAPTCHA info: {e}")
            return None, None
    
    async def inject_token_and_get_score(self, page: Page, token: str) -> Optional[float]:
        """Inject CapSolver token and retrieve reCAPTCHA v3 score"""
        try:
            # Inject the token into reCAPTCHA callback
            score = await page.evaluate(f"""
                async (token) => {{
                    // Set the reCAPTCHA response
                    if (typeof grecaptcha !== 'undefined' && grecaptcha.ready) {{
                        // Wait for reCAPTCHA to be ready
                        return new Promise((resolve) => {{
                            grecaptcha.ready(() => {{
                                // Inject the token
                                const textarea = document.getElementById('g-recaptcha-response');
                                if (textarea) {{
                                    textarea.value = token;
                                }}
                                
                                // Trigger the callback or look for score display
                                setTimeout(() => {{
                                    // Look for score in various common locations
                                    const scoreSelectors = [
                                        '[class*="score"]',
                                        '[id*="score"]',
                                        '.result',
                                        '#result',
                                        '.recaptcha-score',
                                        '[data-score]'
                                    ];
                                    
                                    for (const selector of scoreSelectors) {{
                                        const