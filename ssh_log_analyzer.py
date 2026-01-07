import sys
import subprocess
import traceback

# 自动安装所需依赖
def install_dependencies():
    required_packages = [
        'uapi-sdk-python'
    ]
    
    success = True
    error_message = ""
    
    for package in required_packages:
        try:
            __import__(package)
        except ImportError:
            try:
                print(f"正在安装 {package}...")
                subprocess.check_call([sys.executable, '-m', 'pip', 'install', package], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            except subprocess.CalledProcessError as e:
                success = False
                error_message = f"安装 {package} 失败: {e.stderr.decode()}"
                break
    
    return success, error_message

# 导入所需模块
import re
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from collections import Counter, defaultdict
import socket
from uapi import UapiClient
from uapi.errors import UapiError

class SSHLogAnalyzer:
    def __init__(self):
        self.logs = []
        self.df = None
        self.log_type = None  # 记录日志类型：'ssh' 或 'web'
    
    def parse_log_file(self, file_path):
        """解析日志文件，支持SSH日志和Web访问日志"""
        self.logs = []  # 清空之前的日志数据
        self.log_type = None
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                # 先读取几行来判断日志类型
                sample_lines = [f.readline().strip() for _ in range(10) if f.readline().strip()]
                f.seek(0)  # 重置文件指针
                
                # 判断日志类型
                if any('sshd[' in line for line in sample_lines):
                    self.log_type = 'ssh'
                    self._parse_ssh_logs(f)
                elif any('GET ' in line or 'POST ' in line or 'HTTP/1.' in line for line in sample_lines):
                    self.log_type = 'web'
                    self._parse_web_logs(f)
                else:
                    # 尝试两种格式
                    self._parse_ssh_logs(f)
                    if not self.logs:
                        f.seek(0)
                        self._parse_web_logs(f)
            
            self._create_dataframe()
            return True
        except Exception as e:
            print(f"解析日志文件时出错: {e}")
            return False
    
    def _parse_ssh_logs(self, file_obj):
        """解析SSH日志"""
        # 支持多种SSH日志格式
        ssh_patterns = [
            # 标准格式：Jan  5 10:30:45 server sshd[12345]: ...
            re.compile(r'^(\w+\s+\d+\s+\d+:\d+:\d+)\s+\w+\s+sshd\[(\d+)\]:\s+(.*)$'),
            # 包含年份的格式：2023-01-05T10:30:45.123Z server sshd[12345]: ...
            re.compile(r'^(\d{4}-\d{2}-\d{2}T\d+:\d+:\d+\.\d+Z)\s+\w+\s+sshd\[(\d+)\]:\s+(.*)$'),
            # 其他可能的格式：Jan  5 10:30:45 sshd[12345]: ...
            re.compile(r'^(\w+\s+\d+\s+\d+:\d+:\d+)\s+sshd\[(\d+)\]:\s+(.*)$')
        ]
        
        for line in file_obj:
            line = line.strip()
            if not line:
                continue
            
            for pattern in ssh_patterns:
                match = pattern.match(line)
                if match:
                    timestamp = match.group(1)
                    pid = match.group(2)
                    message = match.group(3)
                    
                    log_entry = {
                        'timestamp': timestamp,
                        'pid': pid,
                        'message': message
                    }
                    
                    # 解析登录相关信息
                    self._parse_ssh_login_info(log_entry)
                    self.logs.append(log_entry)
                    break
    
    def _parse_ssh_login_info(self, log_entry):
        """解析SSH登录相关信息"""
        message = log_entry['message']
        
        # 处理成功登录 - 支持多种格式
        success_patterns = [
            # 标准格式：Accepted password for user from 192.168.1.100 port 12345 ssh2
            re.compile(r'Accepted\s+(\w+)\s+for\s+(\w+)\s+from\s+(\d+\.\d+\.\d+\.\d+)\s+port\s+(\d+)'),
            # 包含ssh版本的格式：Accepted password for user from 192.168.1.100 port 12345 ssh2
            re.compile(r'Accepted\s+(\w+)\s+for\s+(\w+)\s+from\s+(\d+\.\d+\.\d+\.\d+)\s+port\s+(\d+)\s+ssh\d+'),
            # 没有端口的格式：Accepted password for user from 192.168.1.100
            re.compile(r'Accepted\s+(\w+)\s+for\s+(\w+)\s+from\s+(\d+\.\d+\.\d+\.\d+)')
        ]
        
        for pattern in success_patterns:
            success_match = pattern.search(message)
            if success_match:
                log_entry['event_type'] = 'login_success'
                log_entry['method'] = success_match.group(1)
                log_entry['user'] = success_match.group(2)
                log_entry['ip'] = success_match.group(3)
                log_entry['port'] = success_match.group(4) if len(success_match.groups()) > 3 else 'N/A'
                log_entry['success'] = True
                return
        
        # 处理失败登录 - 支持多种格式
        failed_patterns = [
            # 标准格式：Failed password for invalid user admin from 192.168.1.200 port 54321 ssh2
            re.compile(r'Failed\s+(\w+)\s+for\s+(\w+|invalid\s+user\s+\w+)\s+from\s+(\d+\.\d+\.\d+\.\d+)\s+port\s+(\d+)'),
            # 包含ssh版本的格式：Failed password for invalid user admin from 192.168.1.200 port 54321 ssh2
            re.compile(r'Failed\s+(\w+)\s+for\s+(\w+|invalid\s+user\s+\w+)\s+from\s+(\d+\.\d+\.\d+\.\d+)\s+port\s+(\d+)\s+ssh\d+'),
            # 没有端口的格式：Failed password for invalid user admin from 192.168.1.200
            re.compile(r'Failed\s+(\w+)\s+for\s+(\w+|invalid\s+user\s+\w+)\s+from\s+(\d+\.\d+\.\d+\.\d+)')
        ]
        
        for pattern in failed_patterns:
            failed_match = pattern.search(message)
            if failed_match:
                log_entry['event_type'] = 'login_failed'
                log_entry['method'] = failed_match.group(1)
                
                user_part = failed_match.group(2)
                if user_part.startswith('invalid user'):
                    log_entry['user'] = user_part.split(' ')[2]
                    log_entry['valid_user'] = False
                else:
                    log_entry['user'] = user_part
                    log_entry['valid_user'] = True
                
                log_entry['ip'] = failed_match.group(3)
                log_entry['port'] = failed_match.group(4) if len(failed_match.groups()) > 3 else 'N/A'
                log_entry['success'] = False
                return
        
        # 处理其他SSH事件（可以根据需要扩展）
        log_entry['event_type'] = 'other'
        log_entry['success'] = None
    
    def _parse_web_logs(self, file_obj):
        """解析Web访问日志"""
        # 先将中文智能引号替换为英文引号，然后使用标准格式解析
        for line in file_obj:
            line = line.strip()
            if not line:
                continue
            
            try:
                # 替换所有中文智能引号和全角引号为英文引号
                line = line.replace('“', '"').replace('”', '"').replace('‘', '"').replace('’', '"').replace('＂', '"')
                
                # 使用标准Nginx/Apache日志格式的正则表达式
                # 格式：IP - - [timestamp] "request" status_code response_size "referer" "user_agent"
                pattern = re.compile(r'^(\d+\.\d+\.\d+\.\d+)\s+-\s+-\s+\[(.*?)\]\s+"(.*?)"\s+(\d+)\s+(\d+)\s+"(.*?)"\s+"(.*?)"')
                
                match = pattern.match(line)
                if match:
                    # 解析请求行
                    request = match.group(3)
                    req_parts = request.split()
                    if len(req_parts) < 2:
                        continue
                    method = req_parts[0]
                    url = req_parts[1]
                    
                    # 创建日志条目
                    log_entry = {
                        'ip': match.group(1),
                        'timestamp': match.group(2),
                        'method': method,
                        'url': url,
                        'request': request,
                        'status_code': int(match.group(4)),
                        'response_size': int(match.group(5)),
                        'referer': match.group(6),
                        'user_agent': match.group(7),
                        'event_type': 'web_request',
                        'success': 200 <= int(match.group(4)) < 400
                    }
                    
                    self.logs.append(log_entry)
            except Exception as e:
                # 如果解析失败，跳过该行
                continue
    
    def _create_dataframe(self):
        """过滤和准备日志数据"""
        # 直接使用列表操作，不再使用DataFrame
        if self.log_type == 'ssh':
            # 过滤掉不重要的SSH事件
            self.filtered_logs = [log for log in self.logs if log.get('event_type') in ['login_success', 'login_failed']]
        elif self.log_type == 'web':
            # Web日志不需要过滤，保留所有请求
            self.filtered_logs = self.logs.copy()
    
    def analyze(self):
        """执行数据分析"""
        if not hasattr(self, 'filtered_logs') or not self.filtered_logs:
            return None
        
        logs = self.filtered_logs
        
        # 统计总事件数
        total_events = len(logs)
        
        # 统计成功和失败次数
        success_count = sum(1 for log in logs if log.get('success'))
        failed_count = total_events - success_count
        
        # 统计IP频率（top 10）
        ip_counter = Counter(log.get('ip') for log in logs)
        top_ips = dict(ip_counter.most_common(10))
        
        # 统计方法分布
        method_counter = Counter(log.get('method') for log in logs)
        method_distribution = dict(method_counter)
        
        # 获取IP详情
        ip_details = self._get_ip_details()
        
        analysis_results = {
            'total_events': total_events,
            'success_count': success_count,
            'failed_count': failed_count,
            'top_ips': top_ips,
            'method_distribution': method_distribution,
            'ip_details': ip_details,
        }
        
        if self.log_type == 'ssh':
            # 统计top users
            user_counter = Counter(log.get('user') for log in logs)
            analysis_results['top_users'] = dict(user_counter.most_common(10))
        elif self.log_type == 'web':
            # 统计top urls
            url_counter = Counter(log.get('url') for log in logs if 'url' in log)
            analysis_results['top_urls'] = dict(url_counter.most_common(10))
            
            # 统计状态码分布
            status_counter = Counter(log.get('status_code') for log in logs if 'status_code' in log)
            analysis_results['status_distribution'] = dict(status_counter)
        
        return analysis_results
    
    def _get_ip_details(self):
        """获取IP详细统计信息"""
        # 使用defaultdict进行IP分组
        ip_groups = defaultdict(list)
        for log in self.filtered_logs:
            ip = log.get('ip')
            if ip:
                ip_groups[ip].append(log)
        
        ip_details = []
        
        for ip, logs in ip_groups.items():
            total_attempts = len(logs)
            successful_requests = sum(1 for log in logs if log.get('success'))
            failed_requests = total_attempts - successful_requests
            
            # 获取唯一方法列表
            methods_used = list(set(log.get('method') for log in logs))
            
            ip_detail = {
                'ip': ip,
                'total_attempts': total_attempts,
                'successful_requests': successful_requests,
                'failed_requests': failed_requests,
                'methods_used': methods_used
            }
            
            if self.log_type == 'ssh':
                # 统计唯一用户
                unique_users = len(set(log.get('user') for log in logs))
                ip_detail['unique_users'] = unique_users
                ip_detail['successful_logins'] = successful_requests
                ip_detail['failed_logins'] = failed_requests
            elif self.log_type == 'web':
                # 统计唯一URL
                unique_urls = len(set(log.get('url') for log in logs if 'url' in log))
                ip_detail['unique_urls'] = unique_urls
                
                # 计算平均响应大小
                response_sizes = [log.get('response_size', 0) for log in logs if 'response_size' in log]
                avg_response_size = sum(response_sizes) / len(response_sizes) if response_sizes else 0
                ip_detail['avg_response_size'] = avg_response_size
            
            ip_details.append(ip_detail)
        
        # 按总尝试次数排序
        ip_details.sort(key=lambda x: x['total_attempts'], reverse=True)
        
        return ip_details
    
    def visualize(self, analysis_results):
        """可视化分析结果"""
        if not analysis_results:
            return
        
        # 延迟导入matplotlib，只在需要时导入
        try:
            import matplotlib.pyplot as plt
        except ImportError:
            # 自动安装matplotlib
            import subprocess
            import sys
            try:
                print("正在安装matplotlib...")
                subprocess.check_call([sys.executable, '-m', 'pip', 'install', 'matplotlib'], 
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                import matplotlib.pyplot as plt
            except Exception as e:
                print(f"安装matplotlib失败: {e}")
                return
        
        # 创建可视化图表
        plt.figure(figsize=(15, 10))
        
        # 1. 成功 vs 失败请求饼图
        plt.subplot(2, 2, 1)
        success_fail_data = [analysis_results['success_count'], analysis_results['failed_count']]
        labels = ['成功登录', '失败登录'] if self.log_type == 'ssh' else ['成功请求', '失败请求']
        plt.pie(success_fail_data, labels=labels, autopct='%1.1f%%', startangle=90, colors=['#4CAF50', '#F44336'])
        plt.title('结果分布')
        
        # 2. 请求方式分布
        plt.subplot(2, 2, 2)
        method_data = analysis_results['method_distribution']
        plt.bar(method_data.keys(), method_data.values(), color='#2196F3')
        plt.title('请求方式分布')
        plt.xticks(rotation=45)
        
        # 3. Top 10 IP尝试次数
        plt.subplot(2, 2, 3)
        top_ips = analysis_results['top_ips']
        plt.bar(top_ips.keys(), top_ips.values(), color='#FF9800')
        plt.title('Top 10 IP尝试次数')
        plt.xticks(rotation=45)
        
        # 4. 根据日志类型显示不同内容
        plt.subplot(2, 2, 4)
        if self.log_type == 'ssh' and 'top_users' in analysis_results:
            # SSH日志：Top 10 用户登录次数
            top_users = analysis_results['top_users']
            # 将字典转换为列表以便绘图
            users = list(top_users.keys())
            counts = list(top_users.values())
            plt.bar(users, counts, color='#9C27B0')
            plt.title('Top 10 用户登录次数')
            plt.xticks(rotation=45)
        elif self.log_type == 'web':
            # Web日志：状态码分布或Top URL
            if 'status_distribution' in analysis_results and analysis_results['status_distribution']:
                status_data = analysis_results['status_distribution']
                # 将字典转换为列表以便绘图
                status_codes = list(status_data.keys())
                counts = list(status_data.values())
                plt.bar(status_codes, counts, color='#795548')
                plt.title('HTTP状态码分布')
                plt.xticks(rotation=45)
            elif 'top_urls' in analysis_results and analysis_results['top_urls']:
                # 只显示前5个URL，避免过于拥挤
                top_urls = dict(list(analysis_results['top_urls'].items())[:5])
                urls = list(top_urls.keys())
                counts = list(top_urls.values())
                plt.bar(urls, counts, color='#795548')
                plt.title('Top 5 请求URL')
                plt.xticks(rotation=90, fontsize=8)
        
        plt.tight_layout()
        plt.show()
    
    def save_results(self, analysis_results, output_file):
        """保存分析结果到CSV文件"""
        if not analysis_results:
            return False
        
        try:
            import csv
            # 保存IP详细信息到CSV
            ip_details = analysis_results['ip_details']
            if not ip_details:
                return False
            
            with open(output_file, 'w', newline='', encoding='utf-8-sig') as csvfile:
                fieldnames = list(ip_details[0].keys())
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                writer.writeheader()
                
                # 写入数据，转换列表为字符串
                for ip_detail in ip_details:
                    row = ip_detail.copy()
                    if isinstance(row['methods_used'], list):
                        row['methods_used'] = ', '.join(row['methods_used'])
                    writer.writerow(row)
            return True
        except Exception as e:
            print(f"保存分析结果时出错: {e}")
            return False

class Application(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SSH日志分析工具")
        self.geometry("1000x700")
        self.minsize(900, 600)
        
        # 设置主题颜色
        self.bg_color = "#f5f7fa"
        self.primary_color = "#4a7abc"
        self.secondary_color = "#5cb85c"
        self.accent_color = "#f0ad4e"
        self.text_color = "#333333"
        self.light_text = "#666666"
        self.border_color = "#e0e0e0"
        
        self.configure(bg=self.bg_color)
        
        # 设置主题样式
        self.style = ttk.Style()
        self.style.theme_use("clam")
        
        # 配置主题颜色
        self.style.configure("TButton", 
                           background=self.primary_color, 
                           foreground="white", 
                           padding=12, 
                           font=("Arial", 10, "bold"),
                           borderwidth=0,)
        self.style.map("TButton", 
                      background=[("active", "#355c8b"), ("disabled", "#cccccc")])
        
        self.style.configure("TLabelFrame", 
                           background=self.bg_color, 
                           foreground=self.text_color, 
                           font=("Arial", 11, "bold"),
                           bordercolor=self.border_color,
                           relief="groove")
        
        self.style.configure("Treeview", 
                           background="white", 
                           foreground=self.text_color, 
                           rowheight=28,
                           font=("Arial", 9))
        self.style.configure("Treeview.Heading", 
                           background=self.primary_color, 
                           foreground="white", 
                           font=("Arial", 10, "bold"),
                           padding=8)
        self.style.map("Treeview.Heading", 
                      background=[("active", "#355c8b")])
        
        # 配置滚动条样式
        self.style.configure("Vertical.TScrollbar", 
                           background=self.border_color,
                           troughcolor=self.bg_color,
                           arrowcolor=self.text_color)
        self.style.configure("Horizontal.TScrollbar", 
                           background=self.border_color,
                           troughcolor=self.bg_color,
                           arrowcolor=self.text_color)
        
        self.analyzer = SSHLogAnalyzer()
        self.create_widgets()
    
    def create_widgets(self):
        """创建GUI组件"""
        # 主容器
        main_frame = tk.Frame(self, bg=self.bg_color)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # 标题区域
        title_frame = tk.Frame(main_frame, bg=self.bg_color)
        title_frame.pack(pady=15)
        
        # 标题
        title_label = tk.Label(title_frame, 
                              text="🔍 SSH日志分析工具", 
                              font=("Arial", 20, "bold"), 
                              bg=self.bg_color, 
                              fg=self.primary_color)
        title_label.pack(side=tk.LEFT)
        
        # 副标题
        subtitle_label = tk.Label(title_frame, 
                                 text="自动分析SSH/Web日志，可视化展示结果", 
                                 font=("Arial", 10, "italic"), 
                                 bg=self.bg_color, 
                                 fg=self.light_text)
        subtitle_label.pack(side=tk.LEFT, padx=15, pady=5)
        
        # 装饰线
        separator = tk.Frame(main_frame, bg=self.primary_color, height=3)
        separator.pack(fill=tk.X, pady=10)
        
        # 选择文件区域
        file_frame = tk.Frame(main_frame, bg=self.bg_color, relief="raised", borderwidth=1, bd=1, highlightbackground=self.border_color)
        file_frame.pack(pady=15, fill=tk.X, padx=5)
        file_frame.configure(highlightthickness=1)
        
        # 文件选择说明
        file_label = tk.Label(file_frame, 
                             text="选择要分析的日志文件 (.log格式)", 
                             font=("Arial", 10, "bold"), 
                             bg=self.bg_color, 
                             fg=self.text_color, 
                             padx=15, 
                             pady=10)
        file_label.pack(anchor=tk.W)
        
        # 按钮和路径显示区域
        file_content_frame = tk.Frame(file_frame, bg=self.bg_color)
        file_content_frame.pack(fill=tk.X, padx=15, pady=0, ipady=10)
        
        # 选择文件按钮
        self.select_btn = ttk.Button(file_content_frame, 
                                    text="📁 选择日志文件", 
                                    command=self.select_file, 
                                    width=22)
        self.select_btn.pack(side=tk.LEFT, padx=5, pady=5)
        
        # 开始分析按钮
        self.analyze_btn = ttk.Button(file_content_frame, 
                                     text="▶️ 开始分析", 
                                     command=self.start_analysis, 
                                     width=22, 
                                     state=tk.DISABLED)
        self.analyze_btn.pack(side=tk.LEFT, padx=5, pady=5)
        
        # 文件路径显示
        self.file_path_var = tk.StringVar()
        file_path_label = tk.Label(file_content_frame, 
                                 textvariable=self.file_path_var, 
                                 fg=self.primary_color, 
                                 wraplength=600, 
                                 bg="white", 
                                 font=("Arial", 9),
                                 relief="sunken",
                                 borderwidth=1,
                                 padx=10,
                                 pady=5,
                                 anchor=tk.W)
        file_path_label.pack(side=tk.LEFT, fill=tk.X, padx=10, pady=5, expand=True)
        
        # 结果显示区域 - 分为两部分：文本结果和IP表格
        result_frame = tk.Frame(main_frame, bg=self.bg_color)
        result_frame.pack(pady=15, fill=tk.BOTH, expand=True, padx=5)
        
        # 文本结果区域
        text_frame = ttk.LabelFrame(result_frame, text="📋 分析摘要")
        text_frame.pack(pady=5, fill=tk.X, padx=5)
        
        # 文本框带滚动条
        text_scroll = ttk.Scrollbar(text_frame)
        text_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        self.result_text = tk.Text(text_frame, 
                                  height=10, 
                                  width=80, 
                                  font=("Arial", 9), 
                                  bg="white", 
                                  fg=self.text_color, 
                                  relief=tk.FLAT,
                                  yscrollcommand=text_scroll.set)
        self.result_text.pack(fill=tk.BOTH, padx=10, pady=10, expand=True)
        text_scroll.config(command=self.result_text.yview)
        
        # IP详细信息表格
        ip_frame = ttk.LabelFrame(result_frame, text="📊 IP详细信息 (单击IP查看详细信息，无需重复点击，等待返回结果；点击列标题排序)")
        ip_frame.pack(pady=15, fill=tk.BOTH, expand=True, padx=5)
        
        # 创建Treeview
        columns = ("ip", "total_attempts", "successful_logins", "failed_logins", "unique_users", "methods_used")
        self.ip_tree = ttk.Treeview(ip_frame, columns=columns, show="headings")
        
        # 设置列标题和宽度，添加排序功能
        self.ip_tree.heading("ip", text="IP地址", anchor=tk.W, command=lambda: self.sort_treeview("ip", False))
        self.ip_tree.heading("total_attempts", text="总尝试次数", command=lambda: self.sort_treeview("total_attempts", False))
        self.ip_tree.heading("successful_logins", text="成功登录", command=lambda: self.sort_treeview("successful_logins", False))
        self.ip_tree.heading("failed_logins", text="失败登录", command=lambda: self.sort_treeview("failed_logins", False))
        self.ip_tree.heading("unique_users", text="唯一用户数", command=lambda: self.sort_treeview("unique_users", False))
        self.ip_tree.heading("methods_used", text="使用的登录方式", command=lambda: self.sort_treeview("methods_used", False))
        
        # 设置列宽
        self.ip_tree.column("ip", width=170, anchor=tk.W, stretch=tk.YES)
        self.ip_tree.column("total_attempts", width=120, anchor=tk.CENTER, stretch=tk.NO)
        self.ip_tree.column("successful_logins", width=120, anchor=tk.CENTER, stretch=tk.NO)
        self.ip_tree.column("failed_logins", width=120, anchor=tk.CENTER, stretch=tk.NO)
        self.ip_tree.column("unique_users", width=120, anchor=tk.CENTER, stretch=tk.NO)
        self.ip_tree.column("methods_used", width=280, anchor=tk.W, stretch=tk.YES)
        
        # 添加滚动条
        scrollbar_y = ttk.Scrollbar(ip_frame, orient=tk.VERTICAL, command=self.ip_tree.yview)
        scrollbar_x = ttk.Scrollbar(ip_frame, orient=tk.HORIZONTAL, command=self.ip_tree.xview)
        self.ip_tree.configure(yscroll=scrollbar_y.set, xscroll=scrollbar_x.set)
        
        # 布局
        scrollbar_y.pack(side=tk.RIGHT, fill=tk.Y)
        scrollbar_x.pack(side=tk.BOTTOM, fill=tk.X)
        self.ip_tree.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # 添加点击事件
        self.ip_tree.bind("<<TreeviewSelect>>", self.on_ip_select)
        
        # 添加悬停效果事件
        self.ip_tree.bind("<Motion>", self.on_ip_hover)
        self.ip_tree.bind("<Leave>", self.on_ip_leave)
        
        # 创建提示标签
        self.tooltip = tk.Label(self, 
                               text="", 
                               background="lightyellow", 
                               relief="solid", 
                               borderwidth=1, 
                               font=("Arial", 8), 
                               fg=self.text_color,
                               padx=5,
                               pady=2)
        # 初始隐藏提示标签
        self.tooltip.place_forget()
        
        # 排序相关变量
        self.sort_column = None
        self.sort_reverse = False
        
        # 按钮区域
        button_frame = tk.Frame(main_frame, bg=self.bg_color, pady=10)
        button_frame.pack(pady=15, fill=tk.X, padx=5)
        
        # 按钮容器，居中显示
        button_container = tk.Frame(button_frame, bg=self.bg_color)
        button_container.pack(anchor=tk.CENTER)
        
        # 可视化按钮
        self.visualize_btn = ttk.Button(button_container, 
                                      text="📈 生成可视化图表", 
                                      command=self.generate_visualization, 
                                      width=24, 
                                      state=tk.DISABLED)
        self.visualize_btn.pack(side=tk.LEFT, padx=10, pady=5)
        
        # 导出按钮
        self.export_btn = ttk.Button(button_container, 
                                   text="💾 导出IP数据", 
                                   command=self.export_ip_data, 
                                   width=24, 
                                   state=tk.DISABLED)
        self.export_btn.pack(side=tk.LEFT, padx=10, pady=5)
        
        # 导出所有数据按钮
        self.export_all_btn = ttk.Button(button_container, 
                                        text="📤 导出所有数据", 
                                        command=self.export_all_data, 
                                        width=24, 
                                        state=tk.DISABLED)
        self.export_all_btn.pack(side=tk.LEFT, padx=10, pady=5)
        
        # 状态栏
        status_frame = tk.Frame(self, bg=self.primary_color, height=30)
        status_frame.pack(side=tk.BOTTOM, fill=tk.X)
        
        # 状态信息
        self.status_var = tk.StringVar()
        self.status_var.set("就绪 - 等待选择日志文件")
        status_label = tk.Label(status_frame, 
                              textvariable=self.status_var, 
                              font=("Arial", 9), 
                              bg=self.primary_color, 
                              fg="white", 
                              padx=15, 
                              pady=7)
        status_label.pack(anchor=tk.W)
    
    def select_file(self):
        """选择日志文件"""
        file_path = filedialog.askopenfilename(
            filetypes=[("日志文件", "*.log"), ("所有文件", "*.*")],
            title="选择SSH日志文件"
        )
        if file_path:
            self.file_path_var.set(file_path)
            self.analyze_btn.config(state=tk.NORMAL)
    
    def start_analysis(self):
        """开始分析"""
        file_path = self.file_path_var.get()
        if not file_path:
            messagebox.showwarning("警告", "请先选择日志文件")
            return
        
        try:
            # 检查并安装依赖
            self.result_text.delete(1.0, tk.END)
            self.result_text.insert(tk.END, "正在检查并安装所需依赖，不要退出当前页面...\n")
            self.update()
            
            success, error_msg = install_dependencies()
            if not success:
                self.result_text.insert(tk.END, f"依赖安装失败: {error_msg}\n")
                messagebox.showerror("错误", f"依赖安装失败: {error_msg}")
                return
            
            self.result_text.insert(tk.END, "依赖检查完成，正在解析日志文件...\n")
            self.update()
            
            # 解析日志
            success = self.analyzer.parse_log_file(file_path)
            if not success:
                self.result_text.insert(tk.END, "解析日志文件失败\n")
                return
            
            self.result_text.insert(tk.END, "正在执行数据分析...\n")
            self.update()
            
            # 执行分析
            self.analysis_results = self.analyzer.analyze()
            
            if not self.analysis_results:
                self.result_text.insert(tk.END, "未找到有效的日志事件\n")
                # 清空IP表格
                for item in self.ip_tree.get_children():
                    self.ip_tree.delete(item)
                return
            
            # 显示分析结果
            self.result_text.insert(tk.END, "\n=== 分析结果 ===\n")
            self.result_text.insert(tk.END, f"总事件数: {self.analysis_results['total_events']}\n")
            
            if self.analyzer.log_type == 'ssh':
                self.result_text.insert(tk.END, f"成功登录: {self.analysis_results['success_count']}\n")
                self.result_text.insert(tk.END, f"失败登录: {self.analysis_results['failed_count']}\n")
            else:
                self.result_text.insert(tk.END, f"成功请求: {self.analysis_results['success_count']}\n")
                self.result_text.insert(tk.END, f"失败请求: {self.analysis_results['failed_count']}\n")
            
            self.result_text.insert(tk.END, "\n=== Top 10 IP统计 ===\n")
            self.result_text.insert(tk.END, str(self.analysis_results['top_ips']) + "\n")
            
            if self.analyzer.log_type == 'ssh':
                self.result_text.insert(tk.END, "\n=== Top 10 用户统计 ===\n")
                self.result_text.insert(tk.END, str(self.analysis_results['top_users']) + "\n")
            else:
                if 'top_urls' in self.analysis_results and self.analysis_results['top_urls']:
                    self.result_text.insert(tk.END, "\n=== Top 10 URL统计 ===\n")
                    self.result_text.insert(tk.END, str(self.analysis_results['top_urls']) + "\n")
                if 'status_distribution' in self.analysis_results and self.analysis_results['status_distribution']:
                    self.result_text.insert(tk.END, "\n=== HTTP状态码分布 ===\n")
                    self.result_text.insert(tk.END, str(self.analysis_results['status_distribution']) + "\n")
            
            self.result_text.insert(tk.END, "\n=== 请求方式分布 ===\n")
            self.result_text.insert(tk.END, str(self.analysis_results['method_distribution']) + "\n")
            
            # 清空IP表格
            for item in self.ip_tree.get_children():
                self.ip_tree.delete(item)
            
            # 填充IP详细信息到Treeview
            ip_details = self.analysis_results['ip_details']
            for row in ip_details:
                if self.analyzer.log_type == 'ssh':
                    # SSH日志：显示登录相关信息
                    self.ip_tree.insert('', tk.END, values=(row['ip'], row['total_attempts'], 
                                                          row['successful_logins'], row['failed_logins'], 
                                                          row['unique_users'], ', '.join(row['methods_used'])))
                else:
                    # Web日志：显示请求相关信息
                    unique_urls = row.get('unique_urls', 0)
                    avg_response = int(row.get('avg_response_size', 0))
                    self.ip_tree.insert('', tk.END, values=(row['ip'], row['total_attempts'], 
                                                          row['successful_requests'], row['failed_requests'], 
                                                          unique_urls, ', '.join(row['methods_used'])))
            
            # 启用按钮
            self.visualize_btn.config(state=tk.NORMAL)
            self.export_btn.config(state=tk.NORMAL)
            self.export_all_btn.config(state=tk.NORMAL)
            
            messagebox.showinfo("成功", "日志分析完成！")
            
        except Exception as e:
            messagebox.showerror("错误", f"分析过程中出现错误: {str(e)}")
            traceback.print_exc()
    
    def on_ip_select(self, event):
        """处理IP选择事件"""
        # 防止重复触发 - 检查是否已经处理过
        selected_items = self.ip_tree.selection()
        if selected_items:
            selected_item = selected_items[0]
            # 获取当前选中的IP
            ip = self.ip_tree.item(selected_item, 'values')[0]
            # 检查是否已经有相同IP的窗口打开
            for window in self.winfo_children():
                if isinstance(window, tk.Toplevel) and f"IP详细信息 - {ip}" in window.title():
                    window.lift()  # 提升现有窗口到前台
                    return
            # 如果没有现有窗口，创建新窗口
            self.query_ip_info(ip)
    
    def query_ip_info(self, ip):
        """查询IP详细信息"""
        try:
            # 创建IP信息窗口
            ip_window = tk.Toplevel(self)
            ip_window.title(f"IP详细信息 - {ip}")
            ip_window.geometry("600x500")
            
            # 文本框显示IP信息
            info_text = tk.Text(ip_window, height=25, width=70)
            info_text.pack(pady=10, padx=10)
            
            # 本地IP信息
            info_text.insert(tk.END, f"=== IP详细信息 - {ip} ===\n\n")
            
            # 1. 使用UAPI查询IP信息
            info_text.insert(tk.END, "=== UAPI IP信息 ===\n")
            try:
                client = UapiClient("https://uapis.cn")
                result = client.network.get_network_ipinfo(ip=ip)
                info_text.insert(tk.END, f"IP: {result.get('ip', ip)}\n")
                info_text.insert(tk.END, f"起始IP: {result.get('beginip', '未知')}\n")
                info_text.insert(tk.END, f"结束IP: {result.get('endip', '未知')}\n")
                info_text.insert(tk.END, f"地区: {result.get('region', '未知')}\n")
                info_text.insert(tk.END, f"运营商: {result.get('isp', '未知')}\n")
                info_text.insert(tk.END, f"ASN: {result.get('asn', '未知')}\n")
                info_text.insert(tk.END, f"LLC: {result.get('llc', '未知')}\n")
                info_text.insert(tk.END, f"纬度: {result.get('latitude', result.get('lat', '未知'))}\n")
                info_text.insert(tk.END, f"经度: {result.get('longitude', result.get('lng', '未知'))}\n")
            except UapiError as exc:
                info_text.insert(tk.END, f"API查询失败: {str(exc)}\n")
            except Exception as e:
                info_text.insert(tk.END, f"API查询错误: {str(e)}\n")
            
            # 2. 使用UAPI查询Whois信息
            info_text.insert(tk.END, "\n=== UAPI Whois查询 ===\n")
            try:
                client = UapiClient("https://uapis.cn")
                # 尝试解析IP对应的域名，或者直接查询IP的Whois
                result = client.network.get_network_whois(domain=ip, format="json")
                info_text.insert(tk.END, f"域名/IP: {result.get('domain', ip)}\n")
                info_text.insert(tk.END, f"注册商: {result.get('registrar', '未知')}\n")
                info_text.insert(tk.END, f"注册时间: {result.get('creation_date', '未知')}\n")
                info_text.insert(tk.END, f"到期时间: {result.get('expiration_date', '未知')}\n")
                info_text.insert(tk.END, f"更新时间: {result.get('updated_date', '未知')}\n")
                info_text.insert(tk.END, f"状态: {result.get('status', '未知')}\n")
                name_servers = result.get('name_servers', [])
                if name_servers:
                    info_text.insert(tk.END, f"DNS服务器: {', '.join(name_servers)}\n")
            except UapiError as exc:
                info_text.insert(tk.END, f"Whois查询失败: {str(exc)}\n")
            except Exception as e:
                info_text.insert(tk.END, f"Whois查询错误: {str(e)}\n")
            
            # 4. 显示该IP在日志中的详细信息
            info_text.insert(tk.END, "\n=== 日志中的详细信息 ===\n")
            if hasattr(self, 'analysis_results'):
                ip_details = self.analysis_results['ip_details']
                # 使用列表推导式查找IP信息
                ip_info = next((row for row in ip_details if row.get('ip') == ip), None)
                if ip_info:
                    info_text.insert(tk.END, f"总尝试次数: {ip_info['total_attempts']}\n")
                    if self.analyzer.log_type == 'ssh':
                        info_text.insert(tk.END, f"成功登录: {ip_info['successful_logins']}\n")
                        info_text.insert(tk.END, f"失败登录: {ip_info['failed_logins']}\n")
                        info_text.insert(tk.END, f"唯一用户数: {ip_info['unique_users']}\n")
                    else:
                        info_text.insert(tk.END, f"成功请求: {ip_info['successful_requests']}\n")
                        info_text.insert(tk.END, f"失败请求: {ip_info['failed_requests']}\n")
                        info_text.insert(tk.END, f"唯一URL数: {ip_info.get('unique_urls', 0)}\n")
                        info_text.insert(tk.END, f"平均响应大小: {int(ip_info.get('avg_response_size', 0))} 字节\n")
                    info_text.insert(tk.END, f"使用的请求方式: {', '.join(ip_info['methods_used'])}\n")
                else:
                    info_text.insert(tk.END, "未找到该IP的详细信息\n")
            
            # 5. 提示信息
            info_text.insert(tk.END, "\n=== 提示 ===\n")
            info_text.insert(tk.END, "- 此信息仅作为参考\n")
            info_text.insert(tk.END, "- API数据可能存在延迟\n")
            info_text.insert(tk.END, "- 反向DNS可能不准确\n")
            info_text.insert(tk.END, "- 网络可达性受本地网络环境影响\n")
            
            # 禁用编辑
            info_text.config(state=tk.DISABLED)
            
        except Exception as e:
            messagebox.showerror("错误", f"查询IP信息时出现错误: {str(e)}")
    
    def generate_visualization(self):
        """生成可视化图表"""
        try:
            self.analyzer.visualize(self.analysis_results)
        except Exception as e:
            messagebox.showerror("错误", f"生成可视化图表时出现错误: {str(e)}")
    
    def export_ip_data(self):
        """导出IP详细数据"""
        try:
            import csv
            
            if not hasattr(self, 'analysis_results'):
                messagebox.showwarning("警告", "请先进行日志分析")
                return
            
            # 选择保存路径
            file_path = filedialog.asksaveasfilename(
                defaultextension=".csv",
                filetypes=[("CSV文件", "*.csv"), ("所有文件", "*.*")],
                title="导出IP数据"
            )
            
            if file_path:
                ip_details = self.analysis_results['ip_details']
                
                if not ip_details:
                    messagebox.showinfo("提示", "没有IP数据可供导出")
                    return
                
                # 准备CSV列名
                fieldnames = list(ip_details[0].keys())
                
                with open(file_path, 'w', newline='', encoding='utf-8-sig') as csvfile:
                    writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                    writer.writeheader()
                    
                    # 写入数据，转换列表为字符串
                    for ip_detail in ip_details:
                        row = ip_detail.copy()
                        if isinstance(row['methods_used'], list):
                            row['methods_used'] = ', '.join(row['methods_used'])
                        writer.writerow(row)
                
                messagebox.showinfo("成功", f"IP数据已导出到: {file_path}")
        except Exception as e:
            messagebox.showerror("错误", f"导出IP数据时出现错误: {str(e)}")
    
    def export_all_data(self):
        """导出所有分析数据"""
        try:
            import csv
            
            if not hasattr(self, 'analysis_results'):
                messagebox.showwarning("警告", "请先进行日志分析")
                return
            
            # 选择保存路径
            file_path = filedialog.asksaveasfilename(
                defaultextension=".csv",
                filetypes=[("CSV文件", "*.csv"), ("所有文件", "*.*")],
                title="导出所有数据"
            )
            
            if file_path:
                with open(file_path, 'w', encoding='utf-8-sig') as f:
                    # 1. 导出汇总数据
                    f.write("=== 分析汇总 ===\n")
                    f.write("总事件数,成功登录,失败登录\n")
                    f.write(f"{self.analysis_results['total_events']},{self.analysis_results['success_count']},{self.analysis_results['failed_count']}\n")
                    f.write("\n")
                    
                    # 2. 导出IP详细数据
                    f.write("=== IP详细信息 ===\n")
                    ip_details = self.analysis_results['ip_details']
                    if ip_details:
                        fieldnames = list(ip_details[0].keys())
                        writer = csv.DictWriter(f, fieldnames=fieldnames)
                        writer.writeheader()
                        for ip_detail in ip_details:
                            row = ip_detail.copy()
                            if isinstance(row['methods_used'], list):
                                row['methods_used'] = ', '.join(row['methods_used'])
                            writer.writerow(row)
                    f.write("\n")
                    
                    # 3. 导出Top 10 IP数据
                    f.write("=== Top 10 IP统计 ===\n")
                    f.write("IP地址,尝试次数\n")
                    for ip, count in self.analysis_results['top_ips'].items():
                        f.write(f"{ip},{count}\n")
                    f.write("\n")
                    
                    # 4. 导出登录方式分布数据
                    f.write("=== 登录方式分布 ===\n")
                    f.write("登录方式,次数\n")
                    for method, count in self.analysis_results['method_distribution'].items():
                        f.write(f"{method},{count}\n")
                    f.write("\n")
                    
                    # 5. 导出Top 10 用户或URL数据
                    if self.analyzer.log_type == 'ssh' and 'top_users' in self.analysis_results:
                        f.write("=== Top 10 用户统计 ===\n")
                        f.write("用户名,登录次数\n")
                        for user, count in self.analysis_results['top_users'].items():
                            f.write(f"{user},{count}\n")
                    elif self.analyzer.log_type == 'web':
                        if 'top_urls' in self.analysis_results:
                            f.write("=== Top 10 URL统计 ===\n")
                            f.write("URL,请求次数\n")
                            for url, count in self.analysis_results['top_urls'].items():
                                f.write(f"{url},{count}\n")
                            f.write("\n")
                        if 'status_distribution' in self.analysis_results:
                            f.write("=== HTTP状态码分布 ===\n")
                            f.write("状态码,次数\n")
                            for status, count in self.analysis_results['status_distribution'].items():
                                f.write(f"{status},{count}\n")
                
                messagebox.showinfo("成功", f"所有数据已导出到: {file_path}")
        except Exception as e:
            messagebox.showerror("错误", f"导出所有数据时出现错误: {str(e)}")
    
    def sort_treeview(self, column, reverse):
        """对Treeview进行排序"""
        # 获取所有条目
        items = [(self.ip_tree.set(k, column), k) for k in self.ip_tree.get_children('')]
        
        # 尝试将数值列转换为数字类型进行排序
        try:
            items = [(float(v), k) if v.replace('.', '', 1).isdigit() else (v, k) for v, k in items]
        except ValueError:
            pass
        
        # 排序
        items.sort(reverse=reverse)
        
        # 重新排列条目
        for index, (val, k) in enumerate(items):
            self.ip_tree.move(k, '', index)
        
        # 更新排序状态
        self.ip_tree.heading(column, command=lambda: self.sort_treeview(column, not reverse))
        
    def on_ip_hover(self, event):
        """处理IP悬停事件"""
        # 获取当前鼠标位置的条目和列
        item = self.ip_tree.identify_row(event.y)
        column = self.ip_tree.identify_column(event.x)
        
        if item and column:
            # 获取IP地址
            ip = self.ip_tree.item(item, 'values')[0]
            
            # 显示提示
            self.tooltip.config(text=f"查询IP: {ip}")
            self.tooltip.place(x=event.x_root + 10, y=event.y_root + 10)
        else:
            # 隐藏提示
            self.tooltip.place_forget()
    
    def on_ip_leave(self, event):
        """处理鼠标离开Treeview事件"""
        # 隐藏提示
        self.tooltip.place_forget()

if __name__ == "__main__":
    app = Application()
    app.mainloop()
