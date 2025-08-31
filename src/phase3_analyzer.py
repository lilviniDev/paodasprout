#!/usr/bin/env python3
"""
Phase 3: Data Analysis and Reporting
Analyzes reCAPTCHA v3 test results and generates comprehensive reports.
"""

import json
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from typing import Dict, List, Tuple
import logging
from datetime import datetime
import os
from scipy import stats
from sklearn.cluster import KMeans
from sklearn.preprocessing import StandardScaler

class RecaptchaAnalyzer:
    """Comprehensive analyzer for reCAPTCHA v3 test results"""
    
    def __init__(self, results_file: str):
        self.results_file = results_file
        self.data = None
        self.df = None
        
        # Setup logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('data/logs/analysis.log'),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
        
        # Load and prepare data
        self.load_data()
        self.prepare_dataframe()
    
    def load_data(self) -> None:
        """Load test results from JSON file"""
        self.logger.info(f"Loading test results from {self.results_file}")
        
        try:
            with open(self.results_file, 'r') as f:
                self.data = json.load(f)
            
            self.logger.info(f"Loaded {len(self.data['results'])} test results")
            
        except Exception as e:
            self.logger.error(f"Failed to load data: {e}")
            raise
    
    def prepare_dataframe(self) -> None:
        """Convert results to pandas DataFrame for analysis"""
        results = self.data['results']
        
        # Extract relevant fields
        processed_data = []
        for result in results:
            processed_data.append({
                'proxy_host': result['proxy_host'],
                'proxy_port': result['proxy_port'],
                'proxy_type': result['proxy_type'],
                'recaptcha_score': result['recaptcha_score'],
                'success': result['success'],
                'response_time': result['response_time'],
                'test_timestamp': result['test_timestamp'],
                'error_message': result.get('error_message'),
                'browser_fingerprint': result.get('browser_fingerprint', {}),
                'captcha_sitekey': result.get('captcha_sitekey'),
                'page_action': result.get('page_action')
            })
        
        self.df = pd.DataFrame(processed_data)
        
        # Data type conversions
        self.df['test_timestamp'] = pd.to_datetime(self.df['test_timestamp'], unit='s')
        self.df['proxy_type'] = self.df['proxy_type'].astype('category')
        
        # Create additional derived columns
        self.df['score_category'] = self.df['recaptcha_score'].apply(self.categorize_score)
        self.df['proxy_identifier'] = self.df['proxy_host'] + ':' + self.df['proxy_port'].astype(str)
        
        self.logger.info(f"DataFrame prepared with {len(self.df)} rows and {len(self.df.columns)} columns")
    
    def categorize_score(self, score: float) -> str:
        """Categorize reCAPTCHA scores into human-readable categories"""
        if pd.isna(score):
            return 'No Score'
        elif score >= 0.9:
            return 'Very High (0.9-1.0)'
        elif score >= 0.7:
            return 'High (0.7-0.9)'
        elif score >= 0.5:
            return 'Medium (0.5-0.7)'
        elif score >= 0.3:
            return 'Low (0.3-0.5)'
        else:
            return 'Very Low (0.0-0.3)'
    
    def generate_basic_statistics(self) -> Dict:
        """Generate basic statistical summary"""
        self.logger.info("Generating basic statistics")
        
        # Overall statistics
        total_tests = len(self.df)
        successful_tests = self.df['success'].sum()
        success_rate = (successful_tests / total_tests) * 100
        
        # Score statistics for successful tests
        successful_df = self.df[self.df['success'] == True]
        scores = successful_df['recaptcha_score'].dropna()
        
        basic_stats = {
            'test_summary': {
                'total_tests': int(total_tests),
                'successful_tests': int(successful_tests),
                'failed_tests': int(total_tests - successful_tests),
                'success_rate': float(success_rate)
            },
            'score_statistics': {
                'count': int(len(scores)),
                'mean': float(scores.mean()) if len(scores) > 0 else None,
                'median': float(scores.median()) if len(scores) > 0 else None,
                'std': float(scores.std()) if len(scores) > 0 else None,
                'min': float(scores.min()) if len(scores) > 0 else None,
                'max': float(scores.max()) if len(scores) > 0 else None,
                'q25': float(scores.quantile(0.25)) if len(scores) > 0 else None,
                'q75': float(scores.quantile(0.75)) if len(scores) > 0 else None
            },
            'proxy_type_distribution': self.df['proxy_type'].value_counts().to_dict(),
            'score_distribution': self.df['score_category'].value_counts().to_dict(),
            'response_time_stats': {
                'mean': float(self.df['response_time'].mean()),
                'median': float(self.df['response_time'].median()),
                'std': float(self.df['response_time'].std())
            }
        }
        
        return basic_stats
    
    def analyze_proxy_type_correlation(self) -> Dict:
        """Analyze correlation between proxy type and reCAPTCHA scores"""
        self.logger.info("Analyzing proxy type correlation with scores")
        
        successful_df = self.df[self.df['success'] == True]
        
        if len(successful_df) == 0:
            return {'error': 'No successful tests for analysis'}
        
        # Group by proxy type
        proxy_analysis = {}
        
        for proxy_type in successful_df['proxy_type'].unique():
            type_data = successful_df[successful_df['proxy_type'] == proxy_type]
            scores = type_data['recaptcha_score'].dropna()
            
            if len(scores) > 0:
            plt.hist(scores, bins=20, alpha=0.7, edgecolor='black')
            plt.axvline(scores.mean(), color='red', linestyle='--', label=f'Mean: {scores.mean():.3f}')
            plt.axvline(scores.median(), color='orange', linestyle='--', label=f'Median: {scores.median():.3f}')
            plt.xlabel('reCAPTCHA v3 Score')
            plt.ylabel('Frequency')
            plt.title('Distribution of reCAPTCHA v3 Scores')
            plt.legend()
            plt.grid(True, alpha=0.3)
        
        # 2. Score by proxy type box plot
        plt.subplot(2, 2, 2)
        if len(successful_df) > 0:
            sns.boxplot(data=successful_df, x='proxy_type', y='recaptcha_score')
            plt.xticks(rotation=45)
            plt.title('reCAPTCHA Scores by Proxy Type')
            plt.ylabel('reCAPTCHA v3 Score')
        
        # 3. Response time vs score scatter
        plt.subplot(2, 2, 3)
        if len(successful_df) > 0:
            scatter = plt.scatter(successful_df['response_time'], successful_df['recaptcha_score'], 
                                alpha=0.6, c=successful_df['proxy_type'].cat.codes, cmap='viridis')
            plt.xlabel('Response Time (seconds)')
            plt.ylabel('reCAPTCHA v3 Score')
            plt.title('Response Time vs reCAPTCHA Score')
            plt.colorbar(scatter, label='Proxy Type')
        
        # 4. Success rate by proxy type
        plt.subplot(2, 2, 4)
        success_by_type = self.df.groupby('proxy_type')['success'].agg(['sum', 'count'])
        success_rate = (success_by_type['sum'] / success_by_type['count']) * 100
        
        bars = plt.bar(success_rate.index, success_rate.values)
        plt.ylabel('Success Rate (%)')
        plt.title('Success Rate by Proxy Type')
        plt.xticks(rotation=45)
        
        # Add value labels on bars
        for bar in bars:
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height,
                    f'{height:.1f}%', ha='center', va='bottom')
        
        plt.tight_layout()
        plt.savefig(f'{output_dir}/comprehensive_analysis.png', dpi=300, bbox_inches='tight')
        plt.close()
        
        # 5. Detailed score distribution by category
        plt.figure(figsize=(10, 6))
        score_dist = self.df['score_category'].value_counts().sort_index()
        colors = ['#d62728', '#ff7f0e', '#ffbb78', '#2ca02c', '#98df8a']
        
        wedges, texts, autotexts = plt.pie(score_dist.values, labels=score_dist.index, autopct='%1.1f%%',
                                          colors=colors[:len(score_dist)], startangle=90)
        plt.title('Distribution of reCAPTCHA Score Categories')
        plt.axis('equal')
        plt.savefig(f'{output_dir}/score_categories.png', dpi=300, bbox_inches='tight')
        plt.close()
        
        # 6. Time series of test results
        if len(self.df) > 10:
            plt.figure(figsize=(12, 6))
            
            # Sort by timestamp
            time_sorted = self.df.sort_values('test_timestamp')
            
            # Create rolling averages
            window_size = max(10, len(time_sorted) // 20)
            time_sorted['score_rolling'] = time_sorted['recaptcha_score'].rolling(
                window=window_size, min_periods=1).mean()
            time_sorted['success_rolling'] = time_sorted['success'].rolling(
                window=window_size, min_periods=1).mean()
            
            plt.subplot(2, 1, 1)
            plt.plot(time_sorted['test_timestamp'], time_sorted['score_rolling'], 
                    label=f'Rolling Average Score ({window_size} tests)', color='blue')
            plt.scatter(time_sorted[time_sorted['success']]['test_timestamp'], 
                       time_sorted[time_sorted['success']]['recaptcha_score'],
                       alpha=0.3, s=10, color='green', label='Individual Scores')
            plt.ylabel('reCAPTCHA Score')
            plt.title('reCAPTCHA Scores Over Time')
            plt.legend()
            plt.grid(True, alpha=0.3)
            
            plt.subplot(2, 1, 2)
            plt.plot(time_sorted['test_timestamp'], time_sorted['success_rolling'] * 100,
                    label=f'Rolling Success Rate ({window_size} tests)', color='red')
            plt.ylabel('Success Rate (%)')
            plt.xlabel('Test Time')
            plt.title('Success Rate Over Time')
            plt.legend()
            plt.grid(True, alpha=0.3)
            
            plt.tight_layout()
            plt.savefig(f'{output_dir}/time_series_analysis.png', dpi=300, bbox_inches='tight')
            plt.close()
        
        self.logger.info("Visualizations generated successfully")
    
    def generate_detailed_report(self) -> Dict:
        """Generate comprehensive analysis report"""
        self.logger.info("Generating detailed analysis report")
        
        report = {
            'analysis_metadata': {
                'analysis_timestamp': datetime.now().isoformat(),
                'source_file': self.results_file,
                'total_records_analyzed': len(self.df)
            },
            'basic_statistics': self.generate_basic_statistics(),
            'proxy_type_analysis': self.analyze_proxy_type_correlation(),
            'clustering_analysis': self.perform_clustering_analysis()
        }
        
        # Add advanced insights
        report['insights'] = self.generate_insights(report)
        
        # Add recommendations
        report['recommendations'] = self.generate_recommendations(report)
        
        return report
    
    def generate_insights(self, report: Dict) -> List[str]:
        """Generate key insights from the analysis"""
        insights = []
        
        try:
            basic_stats = report['basic_statistics']
            proxy_analysis = report['proxy_type_analysis']
            
            # Success rate insights
            success_rate = basic_stats['test_summary']['success_rate']
            if success_rate > 70:
                insights.append(f"Excellent overall success rate of {success_rate:.1f}% indicates high-quality proxy collection")
            elif success_rate > 50:
                insights.append(f"Good success rate of {success_rate:.1f}% with room for proxy quality improvement")
            else:
                insights.append(f"Low success rate of {success_rate:.1f}% suggests significant proxy quality issues")
            
            # Score insights
            if basic_stats['score_statistics']['count'] > 0:
                mean_score = basic_stats['score_statistics']['mean']
                if mean_score > 0.7:
                    insights.append(f"High average reCAPTCHA score of {mean_score:.3f} indicates good human-like behavior")
                elif mean_score > 0.5:
                    insights.append(f"Moderate average reCAPTCHA score of {mean_score:.3f} suggests mixed proxy quality")
                else:
                    insights.append(f"Low average reCAPTCHA score of {mean_score:.3f} indicates potential bot detection issues")
            
            # Proxy type insights
            if len(proxy_analysis) > 1:
                best_type = max(proxy_analysis.keys(), 
                              key=lambda x: proxy_analysis[x].get('mean_score', 0))
                worst_type = min(proxy_analysis.keys(), 
                               key=lambda x: proxy_analysis[x].get('mean_score', 1))
                
                best_score = proxy_analysis[best_type]['mean_score']
                worst_score = proxy_analysis[worst_type]['mean_score']
                
                insights.append(f"{best_type.capitalize()} proxies perform best with average score {best_score:.3f}")
                insights.append(f"{worst_type.capitalize()} proxies perform worst with average score {worst_score:.3f}")
                
                if best_score - worst_score > 0.2:
                    insights.append("Significant performance difference between proxy types - consider proxy type optimization")
            
            # Statistical significance
            if 'statistical_test' in proxy_analysis and proxy_analysis['statistical_test']['significant']:
                insights.append("Statistically significant differences found between proxy types (p < 0.05)")
            
        except Exception as e:
            self.logger.warning(f"Error generating insights: {e}")
        
        return insights
    
    def generate_recommendations(self, report: Dict) -> List[str]:
        """Generate actionable recommendations"""
        recommendations = []
        
        try:
            basic_stats = report['basic_statistics']
            proxy_analysis = report['proxy_type_analysis']
            
            # Success rate recommendations
            success_rate = basic_stats['test_summary']['success_rate']
            if success_rate < 60:
                recommendations.append("Consider filtering out low-quality proxies to improve overall success rate")
                recommendations.append("Implement proxy health monitoring and automatic replacement")
            
            # Score-based recommendations
            if basic_stats['score_statistics']['count'] > 0:
                high_score_percentage = sum(1 for category in basic_stats['score_distribution'] 
                                          if 'High' in category or 'Very High' in category)
                total_categories = sum(basic_stats['score_distribution'].values())
                
                if high_score_percentage / total_categories < 0.3:
                    recommendations.append("Less than 30% of proxies achieve high scores - consider proxy source optimization")
            
            # Proxy type recommendations
            if len(proxy_analysis) > 1:
                best_performers = []
                for proxy_type, stats in proxy_analysis.items():
                    if stats['mean_score'] > 0.6 and stats['high_score_percentage'] > 40:
                        best_performers.append(proxy_type)
                
                if best_performers:
                    recommendations.append(f"Focus on {', '.join(best_performers)} proxies for best performance")
                
                # Check for underperforming types
                poor_performers = []
                for proxy_type, stats in proxy_analysis.items():
                    if stats['mean_score'] < 0.4 or stats['low_score_percentage'] > 60:
                        poor_performers.append(proxy_type)
                
                if poor_performers:
                    recommendations.append(f"Consider reducing or eliminating {', '.join(poor_performers)} proxies")
            
            # Response time recommendations
            avg_response_time = basic_stats['response_time_stats']['mean']
            if avg_response_time > 30:
                recommendations.append("High average response time suggests network latency issues - consider geographic optimization")
            
            # Cost optimization
            if 'test_summary' in basic_stats:
                failed_tests = basic_stats['test_summary']['failed_tests']
                if failed_tests > 0:
                    wasted_cost = failed_tests * 0.003
                    recommendations.append(f"${wasted_cost:.2f} wasted on failed tests - implement pre-filtering to reduce costs")
        
        except Exception as e:
            self.logger.warning(f"Error generating recommendations: {e}")
        
        return recommendations
    
    def export_results(self, output_dir: str = 'data/output') -> None:
        """Export analysis results in multiple formats"""
        self.logger.info(f"Exporting results to {output_dir}")
        
        os.makedirs(output_dir, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # Generate detailed report
        detailed_report = self.generate_detailed_report()
        
        # Export comprehensive JSON report
        with open(f'{output_dir}/detailed_analysis_{timestamp}.json', 'w') as f:
            json.dump(detailed_report, f, indent=2, default=str)
        
        # Export CSV for further analysis
        export_df = self.df.copy()
        export_df.to_csv(f'{output_dir}/processed_results_{timestamp}.csv', index=False)
        
        # Export summary statistics
        summary_stats = detailed_report['basic_statistics']
        with open(f'{output_dir}/summary_statistics_{timestamp}.json', 'w') as f:
            json.dump(summary_stats, f, indent=2, default=str)
        
        # Generate visualizations
        self.generate_visualizations(f'{output_dir}/plots_{timestamp}')
        
        # Generate text report
        self.generate_text_report(detailed_report, f'{output_dir}/analysis_report_{timestamp}.txt')
        
        self.logger.info("All results exported successfully")
    
    def generate_text_report(self, report: Dict, output_file: str) -> None:
        """Generate human-readable text report"""
        
        with open(output_file, 'w') as f:
            f.write("=" * 80 + "\n")
            f.write("RECAPTCHA v3 PROXY ANALYSIS REPORT\n")
            f.write("=" * 80 + "\n\n")
            
            # Executive Summary
            f.write("EXECUTIVE SUMMARY\n")
            f.write("-" * 40 + "\n")
            
            basic_stats = report['basic_statistics']
            f.write(f"Total proxies tested: {basic_stats['test_summary']['total_tests']:,}\n")
            f.write(f"Successful tests: {basic_stats['test_summary']['successful_tests']:,}\n")
            f.write(f"Overall success rate: {basic_stats['test_summary']['success_rate']:.1f}%\n\n")
            
            if basic_stats['score_statistics']['count'] > 0:
                f.write(f"Average reCAPTCHA score: {basic_stats['score_statistics']['mean']:.3f}\n")
                f.write(f"Score range: {basic_stats['score_statistics']['min']:.3f} - {basic_stats['score_statistics']['max']:.3f}\n")
                f.write(f"Standard deviation: {basic_stats['score_statistics']['std']:.3f}\n\n")
            
            # Proxy Type Analysis
            f.write("PROXY TYPE PERFORMANCE\n")
            f.write("-" * 40 + "\n")
            
            proxy_analysis = report['proxy_type_analysis']
            for proxy_type, stats in proxy_analysis.items():
                if proxy_type != 'statistical_test':
                    f.write(f"\n{proxy_type.upper()} PROXIES:\n")
                    f.write(f"  Count: {stats['count']}\n")
                    f.write(f"  Average score: {stats['mean_score']:.3f}\n")
                    f.write(f"  High scores (≥0.7): {stats['scores_above_07']} ({stats['high_score_percentage']:.1f}%)\n")
                    f.write(f"  Low scores (<0.3): {stats['scores_below_03']} ({stats['low_score_percentage']:.1f}%)\n")
                    f.write(f"  Average response time: {stats['response_time_avg']:.2f}s\n")
            
            # Key Insights
            if 'insights' in report and report['insights']:
                f.write("\nKEY INSIGHTS\n")
                f.write("-" * 40 + "\n")
                for i, insight in enumerate(report['insights'], 1):
                    f.write(f"{i}. {insight}\n")
            
            # Recommendations
            if 'recommendations' in report and report['recommendations']:
                f.write("\nRECOMMENDATIONS\n")
                f.write("-" * 40 + "\n")
                for i, recommendation in enumerate(report['recommendations'], 1):
                    f.write(f"{i}. {recommendation}\n")
            
            # Technical Details
            f.write(f"\nTECHNICAL DETAILS\n")
            f.write("-" * 40 + "\n")
            f.write(f"Analysis timestamp: {report['analysis_metadata']['analysis_timestamp']}\n")
            f.write(f"Source file: {report['analysis_metadata']['source_file']}\n")
            f.write(f"Total records: {report['analysis_metadata']['total_records_analyzed']:,}\n")

async def main():
    """Main execution function for analysis"""
    import argparse
    
    parser = argparse.ArgumentParser(description="Phase 3: reCAPTCHA Analysis")
    parser.add_argument('--input', '-i', default='data/output/test_results.json',
                       help='Input test results file')
    parser.add_argument('--output', '-o', default='data/output',
                       help='Output directory for analysis results')
    
    args = parser.parse_args()
    
    try:
        print("📊 Phase 3: Analysis Starting...")
        print(f"📁 Input file: {args.input}")
        print(f"💾 Output directory: {args.output}")
        print()
        
        # Initialize analyzer
        analyzer = RecaptchaAnalyzer(args.input)
        
        # Generate comprehensive analysis
        start_time = time.time()
        analyzer.export_results(args.output)
        elapsed = time.time() - start_time
        
        print(f"\n✅ Phase 3 Complete!")
        print(f"⏱️  Analysis time: {elapsed:.1f}s")
        print(f"📊 Records analyzed: {len(analyzer.df):,}")
        print(f"📁 Results exported to: {args.output}")
        
        # Print key statistics
        basic_stats = analyzer.generate_basic_statistics()
        print(f"\n📈 Key Results:")
        print(f"   Success rate: {basic_stats['test_summary']['success_rate']:.1f}%")
        if basic_stats['score_statistics']['count'] > 0:
            print(f"   Average score: {basic_stats['score_statistics']['mean']:.3f}")
            print(f"   Score range: {basic_stats['score_statistics']['min']:.3f} - {basic_stats['score_statistics']['max']:.3f}")
        
        proxy_analysis = analyzer.analyze_proxy_type_correlation()
        if proxy_analysis:
            print(f"   Proxy types: {len(proxy_analysis)} types analyzed")
        
    except Exception as e:
        print(f"❌ Phase 3 failed: {e}")
        raise

if __name__ == "__main__":
    import asyncio
    import time
    
    asyncio.run(main())
                proxy_analysis[proxy_type] = {
                    'count': int(len(scores)),
                    'mean_score': float(scores.mean()),
                    'median_score': float(scores.median()),
                    'std_score': float(scores.std()),
                    'min_score': float(scores.min()),
                    'max_score': float(scores.max()),
                    'scores_above_07': int((scores >= 0.7).sum()),
                    'scores_below_03': int((scores < 0.3).sum()),
                    'high_score_percentage': float((scores >= 0.7).sum() / len(scores) * 100),
                    'low_score_percentage': float((scores < 0.3).sum() / len(scores) * 100),
                    'response_time_avg': float(type_data['response_time'].mean())
                }
        
        # Statistical significance testing
        proxy_types = list(proxy_analysis.keys())
        if len(proxy_types) >= 2:
            # ANOVA test for score differences between proxy types
            groups = []
            for proxy_type in proxy_types:
                type_scores = successful_df[successful_df['proxy_type'] == proxy_type]['recaptcha_score'].dropna()
                if len(type_scores) > 1:
                    groups.append(type_scores.values)
            
            if len(groups) >= 2:
                try:
                    f_stat, p_value = stats.f_oneway(*groups)
                    proxy_analysis['statistical_test'] = {
                        'test': 'ANOVA',
                        'f_statistic': float(f_stat),
                        'p_value': float(p_value),
                        'significant': bool(p_value < 0.05)
                    }
                except Exception as e:
                    self.logger.warning(f"Statistical test failed: {e}")
        
        return proxy_analysis
    
    def perform_clustering_analysis(self) -> Dict:
        """Perform clustering analysis on successful proxies"""
        self.logger.info("Performing clustering analysis")
        
        successful_df = self.df[self.df['success'] == True].copy()
        
        if len(successful_df) < 10:
            return {'error': 'Insufficient data for clustering analysis'}
        
        # Prepare features for clustering
        features = ['recaptcha_score', 'response_time']
        clustering_data = successful_df[features].dropna()
        
        if len(clustering_data) < 10:
            return {'error': 'Insufficient complete data for clustering'}
        
        # Standardize features
        scaler = StandardScaler()
        scaled_features = scaler.fit_transform(clustering_data)
        
        # Determine optimal number of clusters using elbow method
        inertias = []
        k_range = range(2, min(11, len(clustering_data)))
        
        for k in k_range:
            kmeans = KMeans(n_clusters=k, random_state=42, n_init=10)
            kmeans.fit(scaled_features)
            inertias.append(kmeans.inertia_)
        
        # Use 3 clusters as default (can be optimized)
        optimal_k = 3
        kmeans = KMeans(n_clusters=optimal_k, random_state=42, n_init=10)
        cluster_labels = kmeans.fit_predict(scaled_features)
        
        # Analyze clusters
        clustering_data['cluster'] = cluster_labels
        cluster_analysis = {}
        
        for cluster_id in range(optimal_k):
            cluster_data = clustering_data[clustering_data['cluster'] == cluster_id]
            
            cluster_analysis[f'cluster_{cluster_id}'] = {
                'size': int(len(cluster_data)),
                'percentage': float(len(cluster_data) / len(clustering_data) * 100),
                'mean_score': float(cluster_data['recaptcha_score'].mean()),
                'mean_response_time': float(cluster_data['response_time'].mean()),
                'score_range': {
                    'min': float(cluster_data['recaptcha_score'].min()),
                    'max': float(cluster_data['recaptcha_score'].max())
                },
                'dominant_proxy_types': cluster_data.index.map(
                    lambda idx: successful_df.iloc[idx]['proxy_type']
                ).value_counts().head(3).to_dict()
            }
        
        return {
            'optimal_clusters': optimal_k,
            'total_clustered': int(len(clustering_data)),
            'cluster_details': cluster_analysis,
            'silhouette_score': float(stats.silhouette_score(scaled_features, cluster_labels)) if len(set(cluster_labels)) > 1 else None
        }
    
    def generate_visualizations(self, output_dir: str = 'data/output/plots') -> None:
        """Generate comprehensive visualizations"""
        self.logger.info(f"Generating visualizations in {output_dir}")
        
        os.makedirs(output_dir, exist_ok=True)
        
        # Set style
        plt.style.use('seaborn-v0_8')
        sns.set_palette("husl")
        
        successful_df = self.df[self.df['success'] == True]
        
        # 1. Score distribution histogram
        plt.figure(figsize=(12, 8))
        plt.subplot(2, 2, 1)
        scores = successful_df['recaptcha_score'].dropna()
        if len(scores) >