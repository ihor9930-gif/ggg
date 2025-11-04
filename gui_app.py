#!/usr/bin/env python3
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
import threading
import time
import os
import re
import json
import email
import hashlib
import zipfile
import csv
import base58
from pathlib import Path
from datetime import datetime
from collections import defaultdict
from queue import Queue, Empty
from concurrent.futures import ThreadPoolExecutor, as_completed

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(BASE_DIR, 'results')
os.makedirs(RESULTS_DIR, exist_ok=True)

FOUND_TXT = os.path.join(RESULTS_DIR, 'found_data.txt')
FOUND_JSON = os.path.join(RESULTS_DIR, 'found_data.json')
FOUND_CSV = os.path.join(RESULTS_DIR, 'found_data.csv')
LOG_PATH = os.path.join(RESULTS_DIR, 'scanner.log')

SCAN_PATTERNS = {
    'Email': [
        {'name': 'Email', 'pattern': r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b'},
    ],
    'Login': [
        {'name': 'Login', 'pattern': r'(?i)(login|username|user)[\s:=]+([^\s\n]+)'},
    ],
    'Password': [
        {'name': 'Email:Pass', 'pattern': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[\s:;|,][^\s]+'},
        {'name': 'Password', 'pattern': r'(?i)(password|pass|pwd)[\s:=]+([^\s\n]+)'},
    ],
    'URL Login:Pass': [
        {'name': 'URL Credentials', 'pattern': r'https?://[a-zA-Z0-9._%+-]+:[a-zA-Z0-9._%+-]+@[^\s]+'},
    ],
    'Gift Card': [
        {'name': 'STEAM', 'pattern': r'\b[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\b'},
        {'name': 'AMAZON', 'pattern': r'\b[A-Z0-9]{4}-[A-Z0-9]{6}-[A-Z0-9]{4}\b'},
        {'name': 'XBOX', 'pattern': r'\b[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\b'},
    ],
    'Promo Code': [
        {'name': 'Promo', 'pattern': r'(?i)(promo|promocode|coupon)[\s:=]+([A-Z0-9-]{4,20})'},
    ],
    'Voucher': [
        {'name': 'Voucher', 'pattern': r'(?i)(voucher|code)[\s:=]+([A-Z0-9-]{6,20})'},
    ],
    'Bank Card': [
        {'name': 'Card Number', 'pattern': r'\b(?:\d[ -]*?){13,19}\b'},
        {'name': 'CVV', 'pattern': r'(?i)(cvv|cvc|security code)[\s:=]+(\d{3,4})'},
        {'name': 'Expiry', 'pattern': r'\b(0[1-9]|1[0-2])/(\d{2}|\d{4})\b'},
    ],
    'Bank Account': [
        {'name': 'IBAN', 'pattern': r'\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b'},
        {'name': 'Account Number', 'pattern': r'(?i)(account|acc)[\s:=]+(\d{8,20})'},
    ],
    'Phone': [
        {'name': 'Phone', 'pattern': r'\+?\d{1,3}[-.\s]?\(?\d{1,4}\)?[-.\s]?\d{1,4}[-.\s]?\d{1,9}'},
    ],
    'Address': [
        {'name': 'Address', 'pattern': r'\d+\s+[\w\s]+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr)'},
    ],
    'Crypto Address': [
        {'name': 'BTC', 'pattern': r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,40}\b'},
        {'name': 'BTC (Bech32)', 'pattern': r'\bbc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,90}\b'},
        {'name': 'ETH/BSC', 'pattern': r'\b0x[a-fA-F0-9]{40}\b'},
        {'name': 'TRX', 'pattern': r'\bT[a-zA-Z0-9]{33}\b'},
        {'name': 'SOL', 'pattern': r'\b[1-9A-HJ-NP-Za-km-z]{32,44}\b'},
    ],
    'Private Key': [
        {'name': 'BTC (WIF)', 'pattern': r'\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b'},
        {'name': 'ETH/HEX', 'pattern': r'\b(0x)?[a-fA-F0-9]{64}\b'},
    ],
    'Public Key': [
        {'name': 'Public Key', 'pattern': r'\b04[a-fA-F0-9]{128}\b'},
    ],
    'Seed Phrase': [
        {'name': '12/24 words', 'pattern': r'\b(([a-z]{3,8}\s+){11}[a-z]{3,8}|([a-z]{3,8}\s+){23}[a-z]{3,8})\b'},
    ],
    'Token': [
        {'name': 'JWT', 'pattern': r'\b(ey[a-zA-Z0-9-_]+\.[a-zA-Z0-9-_]+\.[a-zA-Z0-9-_]+)\b'},
        {'name': 'Discord', 'pattern': r'\b([a-zA-Z0-9]{24}\.[a-zA-Z0-9]{6}\.[a-zA-Z0-9-_]{27,}|mfa\.[a-zA-Z0-9_-]{84})\b'},
    ],
    'Cookie': [
        {'name': 'Cookie', 'pattern': r'(?i)(cookie|set-cookie)[\s:=]+([^\n;]+)'},
    ],
    'API Key': [
        {'name': 'API Key', 'pattern': r'(?i)(api[_-]?key|apikey)[\s:=]+([a-zA-Z0-9_-]{16,64})'},
    ],
    'User Agent': [
        {'name': 'User-Agent', 'pattern': r'(?i)(user-agent|useragent)[\s:=]+([^\n]+)'},
    ],
    'Balance': [
        {'name': 'Balance', 'pattern': r'(?i)(balance|amount)[\s:=]+(\$?\d+\.?\d*)'},
    ],
}

def log_to_file(message):
    try:
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        with open(LOG_PATH, 'a', encoding='utf-8') as f:
            f.write(f"[{timestamp}] {message}\n")
    except Exception:
        pass


class ScannerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("🔍 Сканер конфиденциальных данных")
        self.root.geometry("1600x900")
        
        self.is_running = False
        self.stop_requested = False
        self.current_results = []
        self.all_findings = []
        self.seen_values = set()
        
        self.metrics = {
            'files_processed': 0,
            'total_files': 0,
        }
        
        self.category_vars = {}
        self.keyword_var = tk.StringVar()
        self.threads_var = tk.StringVar(value="4")
        
        self.log_queue = Queue()
        self.result_queue = Queue()
        self.stats_queue = Queue()
        
        self.create_ui()
        self.process_queues()
        
    def process_queues(self):
        try:
            while True:
                msg_type, data = self.log_queue.get_nowait()
                if msg_type == 'log':
                    self._append_log(data)
                elif msg_type == 'status':
                    self.status_var.set(data)
                elif msg_type == 'complete':
                    self._on_complete()
        except Empty:
            pass
        
        try:
            while True:
                finding, filename = self.result_queue.get_nowait()
                finding_hash = hashlib.md5(
                    (finding['category'] + finding['type'] + finding['value'] + finding.get('account', '')).encode()
                ).hexdigest()
                
                if finding_hash not in self.seen_values:
                    self.seen_values.add(finding_hash)
                    self.all_findings.append(finding)
                    self._add_result_to_table(finding, filename)
        except Empty:
            pass
        
        try:
            while True:
                self.stats_queue.get_nowait()
                self.update_stats()
        except Empty:
            pass
        
        self.root.after(100, self.process_queues)
        
    def create_ui(self):
        main_container = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        main_container.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        left_panel = ttk.Frame(main_container, width=300)
        main_container.add(left_panel, weight=0)
        
        right_panel = ttk.Frame(main_container)
        main_container.add(right_panel, weight=1)
        
        ttk.Label(left_panel, text="Параметры парсинга", font=('Arial', 12, 'bold')).pack(pady=5)
        
        keyword_frame = ttk.LabelFrame(left_panel, text="Ключевые слова")
        keyword_frame.pack(fill=tk.X, padx=5, pady=5)
        ttk.Entry(keyword_frame, textvariable=self.keyword_var).pack(fill=tk.X, padx=5, pady=5)
        ttk.Label(keyword_frame, text="(через запятую)", font=('Arial', 8)).pack()
        
        threads_frame = ttk.LabelFrame(left_panel, text="Потоки")
        threads_frame.pack(fill=tk.X, padx=5, pady=5)
        ttk.Spinbox(threads_frame, from_=1, to=16, textvariable=self.threads_var, width=10).pack(padx=5, pady=5)
        
        categories_frame = ttk.LabelFrame(left_panel, text="Категории для парсинга")
        categories_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        canvas = tk.Canvas(categories_frame)
        scrollbar = ttk.Scrollbar(categories_frame, orient="vertical", command=canvas.yview)
        scrollable_frame = ttk.Frame(canvas)
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        
        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        select_all_btn = ttk.Button(left_panel, text="Выбрать все", command=self.select_all_categories)
        select_all_btn.pack(fill=tk.X, padx=5, pady=2)
        
        deselect_all_btn = ttk.Button(left_panel, text="Снять все", command=self.deselect_all_categories)
        deselect_all_btn.pack(fill=tk.X, padx=5, pady=2)
        
        for category in SCAN_PATTERNS.keys():
            var = tk.BooleanVar(value=True)
            self.category_vars[category] = var
            cb = ttk.Checkbutton(scrollable_frame, text=category, variable=var)
            cb.pack(anchor=tk.W, padx=5, pady=2)
        
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        top_frame = ttk.Frame(right_panel)
        top_frame.pack(fill=tk.X, padx=5, pady=5)
        
        ttk.Button(top_frame, text="📄 Файл", command=self.load_file, width=15).pack(side=tk.LEFT, padx=2)
        ttk.Button(top_frame, text="📁 Папка", command=self.load_folder, width=15).pack(side=tk.LEFT, padx=2)
        
        self.start_btn = ttk.Button(top_frame, text="▶ Старт", command=self.start_parsing, width=12)
        self.start_btn.pack(side=tk.LEFT, padx=2)
        
        self.stop_btn = ttk.Button(top_frame, text="⏹ Стоп", command=self.stop_parsing, width=12, state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, padx=2)
        
        ttk.Button(top_frame, text="💾 Сохранить", command=self.save_results, width=15).pack(side=tk.LEFT, padx=2)
        ttk.Button(top_frame, text="📂 По аккаунтам", command=self.save_by_accounts, width=15).pack(side=tk.LEFT, padx=2)
        ttk.Button(top_frame, text="📥 Скачать логи", command=self.download_logs, width=15).pack(side=tk.LEFT, padx=2)
        ttk.Button(top_frame, text="🗑 Очистить", command=self.clear_table, width=12).pack(side=tk.LEFT, padx=2)
        
        stats_frame = ttk.LabelFrame(right_panel, text="Статистика в реальном времени")
        stats_frame.pack(fill=tk.X, padx=5, pady=5)
        
        self.stats_text = tk.Text(stats_frame, height=4, state='disabled', font=('Courier', 9))
        self.stats_text.pack(fill=tk.X, padx=5, pady=5)
        
        self.status_var = tk.StringVar(value="Готов к работе")
        status_label = ttk.Label(right_panel, textvariable=self.status_var, relief=tk.SUNKEN, anchor=tk.W)
        status_label.pack(fill=tk.X, padx=5, pady=2)
        
        progress_frame = ttk.Frame(right_panel)
        progress_frame.pack(fill=tk.X, padx=5, pady=2)
        
        ttk.Label(progress_frame, text="Прогресс:").pack(side=tk.LEFT, padx=5)
        self.progress_bar = ttk.Progressbar(progress_frame, length=400, mode='determinate')
        self.progress_bar.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)
        
        results_frame = ttk.LabelFrame(right_panel, text="Найденные данные")
        results_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        columns = ('Категория', 'Тип', 'Значение', 'Аккаунт', 'Файл', 'Строка')
        self.results_table = ttk.Treeview(results_frame, columns=columns, show='headings', height=10)
        
        self.results_table.heading('Категория', text='Категория')
        self.results_table.heading('Тип', text='Тип')
        self.results_table.heading('Значение', text='Значение')
        self.results_table.heading('Аккаунт', text='Аккаунт (Email)')
        self.results_table.heading('Файл', text='Файл')
        self.results_table.heading('Строка', text='Строка')
        
        self.results_table.column('Категория', width=120)
        self.results_table.column('Тип', width=100)
        self.results_table.column('Значение', width=300)
        self.results_table.column('Аккаунт', width=200)
        self.results_table.column('Файл', width=150)
        self.results_table.column('Строка', width=60)
        
        vsb = ttk.Scrollbar(results_frame, orient="vertical", command=self.results_table.yview)
        hsb = ttk.Scrollbar(results_frame, orient="horizontal", command=self.results_table.xview)
        self.results_table.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        
        self.results_table.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        
        results_frame.grid_rowconfigure(0, weight=1)
        results_frame.grid_columnconfigure(0, weight=1)
        
        log_frame = ttk.LabelFrame(right_panel, text="Лог процесса")
        log_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        self.log_text = scrolledtext.ScrolledText(log_frame, height=6, state='disabled')
        self.log_text.pack(fill=tk.BOTH, expand=True)
        
    def select_all_categories(self):
        for var in self.category_vars.values():
            var.set(True)
        self.log("Все категории выбраны")
        
    def deselect_all_categories(self):
        for var in self.category_vars.values():
            var.set(False)
        self.log("Все категории сняты")
        
    def log(self, message):
        self.log_queue.put(('log', message))
        log_to_file(message)
        
    def _append_log(self, message):
        self.log_text.configure(state='normal')
        timestamp = datetime.now().strftime('%H:%M:%S')
        self.log_text.insert(tk.END, f"[{timestamp}] {message}\n")
        self.log_text.see(tk.END)
        self.log_text.configure(state='disabled')
        print(message)
        
    def update_stats(self):
        stats_by_category = defaultdict(int)
        for finding in self.all_findings:
            stats_by_category[finding['category']] += 1
        
        stats_text = f"Обработано: {self.metrics['files_processed']}/{self.metrics['total_files']} файлов | "
        stats_text += f"Всего найдено: {len(self.all_findings)}\n"
        
        if stats_by_category:
            for cat, count in sorted(stats_by_category.items()):
                stats_text += f"{cat}: {count}  "
        
        self.stats_text.configure(state='normal')
        self.stats_text.delete(1.0, tk.END)
        self.stats_text.insert(1.0, stats_text)
        self.stats_text.configure(state='disabled')
        
        if self.metrics['total_files'] > 0:
            progress = (self.metrics['files_processed'] / self.metrics['total_files']) * 100
            self.progress_bar['value'] = progress
            
    def _add_result_to_table(self, finding, filename):
        account = finding.get('account', '')
        value = finding['value']
        if len(value) > 60:
            value = value[:60] + '...'
            
        values = (
            finding['category'],
            finding['type'],
            value,
            account,
            os.path.basename(filename),
            finding.get('line', '')
        )
        self.results_table.insert('', 0, values=values)
    
    def load_file(self):
        file_paths = filedialog.askopenfilenames(
            title="Выберите файлы для парсинга",
            filetypes=[
                ("All supported", "*.txt *.log *.eml *.json *.zip"),
                ("Text files", "*.txt"),
                ("Log files", "*.log"),
                ("Email files", "*.eml"),
                ("JSON files", "*.json"),
                ("ZIP archives", "*.zip"),
                ("All files", "*.*")
            ]
        )
        
        if not file_paths:
            return
            
        self.current_results = list(file_paths)
        self.log(f"Загружено {len(file_paths)} файл(ов)")
        messagebox.showinfo("Готово", f"Загружено {len(file_paths)} файл(ов). Нажмите 'Старт' для начала парсинга.")
        
    def load_folder(self):
        folder_path = filedialog.askdirectory(title="Выберите папку для парсинга")
        
        if not folder_path:
            return
        
        files = []
        for root, dirs, filenames in os.walk(folder_path):
            for filename in filenames:
                file_path = os.path.join(root, filename)
                files.append(file_path)
        
        self.current_results = files
        self.log(f"Найдено {len(files)} файл(ов) в папке {os.path.basename(folder_path)}")
        messagebox.showinfo("Готово", f"Найдено {len(files)} файл(ов) в папке. Нажмите 'Старт' для начала парсинга.")
        
    def start_parsing(self):
        if not self.current_results:
            messagebox.showwarning("Ошибка", "Сначала загрузите файл или папку!")
            return
        
        selected_categories = [cat for cat, var in self.category_vars.items() if var.get()]
        if not selected_categories:
            messagebox.showwarning("Ошибка", "Выберите хотя бы одну категорию для парсинга!")
            return
        
        self.start_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.is_running = True
        self.stop_requested = False
        self.log_queue.put(('status', "Парсинг выполняется..."))
        
        self.metrics = {
            'files_processed': 0,
            'total_files': len(self.current_results),
        }
        self.all_findings = []
        self.seen_values = set()
        
        self.progress_bar['value'] = 0
        
        for item in self.results_table.get_children():
            self.results_table.delete(item)
        
        self.update_stats()
        
        self.log(f"=== Начало парсинга {len(self.current_results)} файл(ов) с {self.threads_var.get()} потоками ===")
        
        thread = threading.Thread(target=self._parse_files, daemon=True)
        thread.start()
        
    def stop_parsing(self):
        self.stop_requested = True
        self.log("Запрошена остановка парсинга...")
        
    def _parse_files(self):
        try:
            num_threads = int(self.threads_var.get())
            selected_categories = [cat for cat, var in self.category_vars.items() if var.get()]
            keywords = [k.strip().lower() for k in self.keyword_var.get().split(',') if k.strip()]
            
            with ThreadPoolExecutor(max_workers=num_threads) as executor:
                futures = {executor.submit(self.process_and_scan_file, file_path, selected_categories, keywords): file_path 
                          for file_path in self.current_results}
                
                for future in as_completed(futures):
                    if self.stop_requested:
                        self.log("Парсинг остановлен пользователем")
                        break
                    
                    file_path = futures[future]
                    try:
                        findings, log_msg = future.result()
                        if log_msg:
                            self.log(log_msg)
                        if findings:
                            for finding in findings:
                                self.result_queue.put((finding, file_path))
                        
                        self.metrics['files_processed'] += 1
                        self.stats_queue.put(True)
                    except Exception as e:
                        self.log(f"Ошибка обработки {os.path.basename(file_path)}: {e}")
                        self.metrics['files_processed'] += 1
                        self.stats_queue.put(True)
            
            self.log("=== Парсинг завершён ===")
            self.log_queue.put(('complete', None))
            
        except Exception as e:
            self.log(f"Ошибка при парсинге: {e}")
            self.log_queue.put(('complete', None))
    
    def process_and_scan_file(self, file_path, selected_categories, keywords):
        log_msg = f"Обработка: {os.path.basename(file_path)}"
        text = self.process_file(file_path)
        if text:
            findings = self.scan_text(text, file_path, selected_categories, keywords)
            return findings, log_msg
        return [], log_msg
    
    def process_file(self, file_path):
        ext = Path(file_path).suffix.lower()
        
        try:
            if ext == '.zip':
                extract_path = os.path.join(RESULTS_DIR, 'temp_extracted')
                os.makedirs(extract_path, exist_ok=True)
                
                try:
                    with zipfile.ZipFile(file_path, 'r') as zip_ref:
                        zip_ref.extractall(extract_path)
                    
                    all_text = []
                    for root, dirs, files in os.walk(extract_path):
                        for filename in files:
                            fp = os.path.join(root, filename)
                            txt = self.process_file(fp)
                            if txt:
                                all_text.append(txt)
                    
                    return '\n'.join(all_text)
                finally:
                    try:
                        import shutil
                        if os.path.exists(extract_path):
                            shutil.rmtree(extract_path)
                    except:
                        pass
                
            elif ext == '.eml':
                with open(file_path, 'rb') as f:
                    msg = email.message_from_binary_file(f)
                
                text_content = []
                if msg.is_multipart():
                    for part in msg.walk():
                        if part.get_content_type() == 'text/plain':
                            try:
                                payload = part.get_payload(decode=True)
                                if payload:
                                    text_content.append(payload.decode('utf-8', errors='ignore'))
                            except:
                                pass
                else:
                    try:
                        payload = msg.get_payload(decode=True)
                        if payload:
                            text_content.append(payload.decode('utf-8', errors='ignore'))
                    except:
                        pass
                
                return '\n'.join(text_content)
                
            elif ext == '.json':
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    data = json.load(f)
                    return json.dumps(data, indent=2, ensure_ascii=False)
                    
            elif ext in ['.txt', '.log']:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    return f.read()
            else:
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        return f.read()
                except:
                    return None
                    
        except Exception as e:
            log_to_file(f"Ошибка чтения {os.path.basename(file_path)}: {e}")
            return None
    
    def scan_text(self, text, filename, selected_categories, keywords):
        findings = []
        lines = text.split('\n')
        
        for i, line in enumerate(lines, 1):
            if self.stop_requested:
                break
            
            if keywords:
                line_lower = line.lower()
                if not any(kw in line_lower for kw in keywords):
                    continue
            
            account_email = ''
            email_match = re.search(r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b', line)
            if email_match:
                account_email = email_match.group(0)
            
            for category in selected_categories:
                if category not in SCAN_PATTERNS:
                    continue
                    
                patterns = SCAN_PATTERNS[category]
                for pattern_info in patterns:
                    matches = re.finditer(pattern_info['pattern'], line, re.IGNORECASE)
                    for match in matches:
                        value = match.group(0)
                        
                        context_data = self.extract_context(lines, i, category, pattern_info['name'])
                        
                        finding = {
                            'category': category,
                            'type': pattern_info['name'],
                            'value': value,
                            'line': i,
                            'account': account_email,
                            'filename': filename,
                            'context': context_data
                        }
                        
                        findings.append(finding)
        
        return findings
    
    def extract_context(self, lines, current_line_idx, category, type_name):
        context_window = 3
        start_idx = max(0, current_line_idx - context_window - 1)
        end_idx = min(len(lines), current_line_idx + context_window)
        
        context_lines = lines[start_idx:end_idx]
        context = '\n'.join(context_lines)
        
        context_data = {}
        
        if category == 'Gift Card':
            card_num_match = re.search(r'\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b', context)
            if card_num_match:
                context_data['linked_card'] = card_num_match.group(0)
        
        elif category == 'Crypto Address':
            balance_match = re.search(r'(?i)(balance|amount)[\s:=]+(\$?\d+\.?\d*)', context)
            if balance_match:
                context_data['balance'] = balance_match.group(2)
            
            private_key_match = re.search(r'\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b', context)
            if private_key_match:
                context_data['private_key'] = private_key_match.group(0)
        
        elif category == 'Bank Card':
            cvv_match = re.search(r'(?i)(cvv|cvc)[\s:=]+(\d{3,4})', context)
            if cvv_match:
                context_data['cvv'] = cvv_match.group(2)
            
            expiry_match = re.search(r'\b(0[1-9]|1[0-2])/(\d{2}|\d{4})\b', context)
            if expiry_match:
                context_data['expiry'] = expiry_match.group(0)
        
        return context_data
    
    def _on_complete(self):
        self.is_running = False
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        status_msg = f"Готово. Обработано файлов: {self.metrics['files_processed']}, найдено элементов: {len(self.all_findings)}"
        self.status_var.set(status_msg)
        self.progress_bar['value'] = 100
        
        if not self.stop_requested:
            messagebox.showinfo("Готово", f"Парсинг завершён!\n\nОбработано файлов: {self.metrics['files_processed']}\nНайдено элементов: {len(self.all_findings)}")
    
    def clear_table(self):
        for item in self.results_table.get_children():
            self.results_table.delete(item)
        self.all_findings = []
        self.seen_values = set()
        self.log("Таблица очищена")
        self.update_stats()
        
    def download_logs(self):
        if not os.path.exists(LOG_PATH):
            messagebox.showwarning("Предупреждение", "Лог файл не найден")
            return
        
        save_path = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("Log files", "*.log"), ("All files", "*.*")],
            initialfile=f"scanner_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        )
        
        if save_path:
            try:
                import shutil
                shutil.copy(LOG_PATH, save_path)
                messagebox.showinfo("Успех", f"Логи сохранены в:\n{save_path}")
                self.log(f"Логи скачаны: {save_path}")
            except Exception as e:
                messagebox.showerror("Ошибка", f"Не удалось скопировать логи: {e}")
        
    def save_results(self):
        if not self.all_findings:
            messagebox.showwarning("Предупреждение", "Нет данных для сохранения")
            return
        
        try:
            with open(FOUND_TXT, 'w', encoding='utf-8') as f:
                f.write("=== РЕЗУЛЬТАТЫ СКАНИРОВАНИЯ ===\n\n")
                for finding in self.all_findings:
                    f.write(f"[{finding['category']} - {finding['type']}]\n")
                    f.write(f"Значение: {finding['value']}\n")
                    f.write(f"Аккаунт: {finding.get('account', 'N/A')}\n")
                    f.write(f"Файл: {os.path.basename(finding.get('filename', 'N/A'))}\n")
                    f.write(f"Строка: {finding.get('line', 'N/A')}\n")
                    if finding.get('context'):
                        f.write(f"Контекст: {finding['context']}\n")
                    f.write("-" * 60 + "\n\n")
            
            with open(FOUND_JSON, 'w', encoding='utf-8') as f:
                json.dump(self.all_findings, f, ensure_ascii=False, indent=2)
            
            with open(FOUND_CSV, 'w', encoding='utf-8', newline='') as f:
                if self.all_findings:
                    fieldnames = ['category', 'type', 'value', 'account', 'filename', 'line', 'context']
                    writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
                    writer.writeheader()
                    for finding in self.all_findings:
                        row = finding.copy()
                        if 'context' in row and isinstance(row['context'], dict):
                            row['context'] = json.dumps(row['context'])
                        writer.writerow(row)
            
            messagebox.showinfo("Успех", f"Результаты сохранены:\n{FOUND_TXT}\n{FOUND_JSON}\n{FOUND_CSV}")
            self.log(f"Результаты сохранены в {RESULTS_DIR}")
            
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось сохранить результаты: {e}")
    
    def save_by_accounts(self):
        if not self.all_findings:
            messagebox.showwarning("Предупреждение", "Нет данных для сохранения")
            return
        
        folder_path = filedialog.askdirectory(title="Выберите папку для сохранения аккаунтов")
        
        if not folder_path:
            return
        
        try:
            by_account = defaultdict(list)
            for finding in self.all_findings:
                account = finding.get('account', 'unknown')
                if account:
                    by_account[account].append(finding)
            
            accounts_folder = os.path.join(folder_path, f"accounts_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
            os.makedirs(accounts_folder, exist_ok=True)
            
            account_count = 0
            for account, findings in by_account.items():
                safe_filename = re.sub(r'[^\w\-_\.]', '_', account)
                
                txt_file = os.path.join(accounts_folder, f"{safe_filename}.txt")
                with open(txt_file, 'w', encoding='utf-8') as f:
                    f.write(f"=== АККАУНТ: {account} ===\n")
                    f.write(f"Найдено элементов: {len(findings)}\n")
                    f.write("=" * 60 + "\n\n")
                    
                    for finding in findings:
                        f.write(f"[{finding['category']} - {finding['type']}]\n")
                        f.write(f"{finding['value']}\n")
                        f.write(f"Файл: {os.path.basename(finding.get('filename', 'N/A'))}\n")
                        f.write(f"Строка: {finding.get('line', 'N/A')}\n")
                        if finding.get('context'):
                            f.write(f"Контекст: {finding['context']}\n")
                        f.write("\n" + "-" * 60 + "\n\n")
                
                json_file = os.path.join(accounts_folder, f"{safe_filename}.json")
                with open(json_file, 'w', encoding='utf-8') as f:
                    json.dump(findings, f, ensure_ascii=False, indent=2)
                
                csv_file = os.path.join(accounts_folder, f"{safe_filename}.csv")
                with open(csv_file, 'w', encoding='utf-8', newline='') as f:
                    if findings:
                        fieldnames = ['category', 'type', 'value', 'account', 'filename', 'line', 'context']
                        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction='ignore')
                        writer.writeheader()
                        for finding in findings:
                            row = finding.copy()
                            if 'context' in row and isinstance(row['context'], dict):
                                row['context'] = json.dumps(row['context'])
                            writer.writerow(row)
                
                account_count += 1
                self.log(f"Сохранён аккаунт: {account}")
            
            messagebox.showinfo("Успех", f"Сохранено {account_count} аккаунтов (TXT, JSON, CSV) в:\n{accounts_folder}")
            self.log(f"Сохранено {account_count} аккаунтов в {accounts_folder}")
            
        except Exception as e:
            messagebox.showerror("Ошибка", f"Ошибка сохранения: {e}")
            self.log(f"Ошибка сохранения аккаунтов: {e}")


def main():
    root = tk.Tk()
    app = ScannerApp(root)
    root.mainloop()


if __name__ == "__main__":
    print("=" * 60)
    print("🔍 Сканер конфиденциальных данных - GUI Application")
    print("=" * 60)
    print("Запуск приложения...")
    print("=" * 60)
    main()
