from scapy.all import ARP, Ether, srp1, IP, sr1, ICMP
from scapy.config import conf
import socket
import tkinter as tk
from tkinter import ttk, messagebox
import threading
import ipaddress
import re
import time
from queue import Queue
import ctypes
import sys

conf.verb = 0  # 关闭Scapy冗余输出

class PortScanner(ttk.Frame):
    def __init__(self, master=None):
        super().__init__(master)
        self.master = master
        self.master.title("Port Scanner")
        self.master.geometry("400x400")
        self.pack(fill=tk.BOTH, expand=True)
        
        self.running = False
        self.stop_event = threading.Event()
        self.port_queue = Queue()
        self.ip_queue = Queue()
        self.ip_up_list = []
        
        
        self.protocol_var = tk.IntVar(value=1)  # 默认TCP协议
        self.create_widgets()

    def create_widgets(self):
        """创建界面组件"""
        # 输入区域
        input_frame = ttk.Frame(self)
        input_frame.pack(padx=10, pady=5, fill=tk.X)

        # 目标IP/子网输入框及其提示
        ttk.Label(input_frame, text="目标IP/子网:").grid(row=0, column=0, sticky='w', pady=2)
        self.ip_entry = ttk.Entry(input_frame, width=30)
        self.ip_entry.grid(row=0, column=1, padx=5)

        self.status_var = tk.StringVar()
        self.status_var.set("(可以输入单个IP地址或者输入子网地址)")
        ttk.Label(input_frame, textvariable=self.status_var).grid(row=1, column=0, columnspan=2, sticky=tk.W+tk.E, pady=2)

        # 端口范围输入框及其提示
        ttk.Label(input_frame, text="端口范围:").grid(row=2, column=0, sticky='w', pady=2)
        self.port_entry = ttk.Entry(input_frame, width=30)
        self.port_entry.grid(row=2, column=1, padx=5)
        self.port_entry.insert(0, "1-1024")  # 默认端口范围

        self.status_var1 = tk.StringVar()
        self.status_var1.set("(可以输入a-b，也可以输入单个端口。若不填扫描所有端口)")
        ttk.Label(input_frame, textvariable=self.status_var1).grid(row=3, column=0, columnspan=2, sticky=tk.W+tk.E, pady=2)

        # 线程数输入框
        ttk.Label(input_frame, text="线程数:").grid(row=4, column=0, sticky='w', pady=2)
        self.thread_entry = ttk.Entry(input_frame, width=10)
        self.thread_entry.grid(row=4, column=1, sticky='w', padx=5)
        self.thread_entry.insert(0, "200")

        # 协议选择
        protocol_frame = ttk.Frame(input_frame)
        protocol_frame.grid(row=5, column=0, columnspan=2, pady=5)
        ttk.Radiobutton(protocol_frame, text="TCP", variable=self.protocol_var, value=1).pack(side=tk.LEFT, padx=5)
        ttk.Radiobutton(protocol_frame, text="UDP", variable=self.protocol_var, value=2).pack(side=tk.LEFT, padx=5)

        # 控制按钮
        btn_frame = ttk.Frame(self)
        btn_frame.pack(pady=5)
        self.scan_btn = ttk.Button(btn_frame, text="开始扫描", command=self.toggle_scan)
        self.scan_btn.pack(side=tk.LEFT, padx=10)

        # 输出区域
        output_frame = ttk.Frame(self)
        output_frame.pack(padx=10, pady=5, fill=tk.BOTH, expand=True)
                
        self.output_text = tk.Text(output_frame, wrap=tk.WORD, height=15)
        scrollbar = ttk.Scrollbar(output_frame, command=self.output_text.yview)
        self.output_text.configure(yscrollcommand=scrollbar.set)
                
        self.output_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def log(self, message):
        """线程安全地输出日志"""
        self.output_text.after(0, self._append_log, message + "\n")

    def _append_log(self, message):
        self.output_text.insert(tk.END, message)
        self.output_text.see(tk.END)

    def validate_inputs(self):
        """验证输入有效性"""
        ip = self.ip_entry.get().strip()
        if not self.is_valid_ip(ip):
            messagebox.showerror("错误", "无效的IP地址或子网")
            return False
        
        if not self.is_valid_port(self.port_entry.get().strip()):
            messagebox.showerror("错误", "无效的端口格式，示例: 80,443 或 1-100")
            return False
        
        try:
            threads = int(self.thread_entry.get())
            if threads < 1 or threads > 500:
                raise ValueError
        except ValueError:
            messagebox.showerror("错误", "线程数应为1-500之间的整数")
            return False
        
        return True

    @staticmethod
    def is_valid_ip(ip_str):
        """验证IP地址或子网格式"""
        try:
            if '/' in ip_str:
                ipaddress.ip_network(ip_str, strict=False)
            else:
                ipaddress.ip_address(ip_str)
            return True
        except ValueError:
            return False

    @staticmethod
    def is_valid_port(port_str):
        """验证端口格式"""
        if not port_str:
            return True
        pattern = r'^(\d+(-\d+)?)(,\s*\d+(-\d+)?)*$'
        return re.match(pattern, port_str) is not None

    def parse_ports(self, port_str):
        """解析端口范围字符串为端口列表"""
        ports = set()
        if not port_str:
            return range(1, 65536)
        
        for part in port_str.split(','):
            if '-' in part:
                start, end = map(int, part.split('-'))
                ports.update(range(start, end+1))
            else:
                ports.add(int(part))
        return sorted(ports)

    def toggle_scan(self):
        """切换扫描状态"""
        if self.running:
            self.stop_scan()
        else:
            self.start_scan()

    def start_scan(self):
        """启动扫描"""
        if not self.validate_inputs():
            return
        
        self.running = True
        self.stop_event.clear()
        self.scan_btn.config(text="停止扫描")
        self.output_text.delete(1.0, tk.END)
        
        # 获取输入参数
        ip = self.ip_entry.get().strip()
        ports = self.parse_ports(self.port_entry.get().strip())
        threads = int(self.thread_entry.get())
        protocol = self.protocol_var.get()

        # 启动扫描线程
        scan_thread = threading.Thread(
            target=self.run_scan,
            args=(ip, ports, protocol, threads),
            daemon=True
        )
        scan_thread.start()

    def stop_scan(self):
        """停止扫描"""
        self.running = False
        self.stop_event.set()
        self.scan_btn.config(text="开始扫描")
        self.log("[!] 扫描已中止")

    def run_scan(self, target, ports, protocol, num_threads):
        """执行扫描主逻辑"""
        try:
            # 存活主机检测
            hosts = self.scan_hosts(target)
            self.log(f"[*] 存活主机: {', '.join(hosts) or '无'}")

            # 端口扫描
            if not hosts:
                return
            
            self.log("[*] 开始端口扫描...")
            for host in hosts:
                for port in ports:
                    if not self.running:
                        return
                    self.port_queue.put((host, port))

            # 启动工作线程
            for _ in range(num_threads):
                threading.Thread(
                    target=self.port_worker,
                    args=(protocol,),
                    daemon=True
                ).start()

            # 等待队列处理完成
            self.port_queue.join()
            if self.running:
                self.log("[+] 扫描完成")
                self.master.after(0, lambda: messagebox.showinfo("完成", "扫描任务已完成"))

        except Exception as e:
            self.log(f"[!] 错误: {str(e)}")
        finally:
            self.master.after(0, self.stop_scan)

    def scan_hosts(self, target):
        """扫描存活主机"""
        self.log("[*] 正在检测存活主机...")
        self.ip_up_list = []
        
        try:
            if '/' in target:
                network = ipaddress.ip_network(target, strict=False)
                hosts = [str(ip) for ip in network.hosts()]
            else:
                hosts = [target]

            # 多线程Ping扫描
            threads = []
            for ip in hosts:
                if not self.running:
                    break
                t = threading.Thread(target=self.ping_host, args=(ip,), daemon=True)
                t.start()
                threads.append(t)
                time.sleep(0.01)
            
            for t in threads:
                t.join()
            
            return sorted(self.ip_up_list, key=lambda x: tuple(map(int, x.split('.'))))
        
        except Exception as e:
            self.log(f"[!] 主机扫描错误: {str(e)}")
            return []

    def ping_host(self, ip):
        """使用ARP+ICMP检测主机存活"""
        try:
            # ARP扫描（局域网有效）
            arp = Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=ip)
            resp = srp1(arp, timeout=1, verbose=0)
            if resp:
                self.ip_up_list.append(ip)
                return

            # ICMP Ping
            packet = IP(dst=ip)/ICMP()
            resp = sr1(packet, timeout=1, verbose=0)
            if resp:
                self.ip_up_list.append(ip)
        except:
            pass

    def port_worker(self, protocol):
        """端口扫描工作线程"""
        while self.running and not self.port_queue.empty():
            try:
                host, port = self.port_queue.get_nowait()
                if protocol == 1:
                    self.scan_tcp(host, port)
                else:
                    self.scan_udp(host, port)
            except:
                break
            finally:
                self.port_queue.task_done()

    def scan_tcp(self, host, port):
        """TCP SYN扫描"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((host, port))
            if result == 0:
                self.log(f"[+] {host}:{port} TCP开放")
        except:
            pass
        finally:
            sock.close()

    def scan_udp(self, host, port):
        """UDP端口扫描"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2)
            
            # 发送特定协议的探测数据（示例：DNS查询）
            if port == 53:
                probe = bytes.fromhex("AAAA010000010000000000000377777701660379730000010001")
            else:
                probe = b''
                
            sock.sendto(probe, (host, port))
            
            try:
                data, addr = sock.recvfrom(1024)
                self.log(f"[+] {host}:{port} UDP 开放")
            except socket.timeout:
                    pass  
            except Exception as e:
                self.log(f"[?] {host}:{port} UDP 异常: {str(e)}")
                
        except Exception as e:
            self.log(f"[!] UDP扫描错误: {str(e)}")
        finally:
            sock.close()

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

def run_as_admin():
    if not is_admin():
        ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            sys.executable,
            " ".join(sys.argv),
            None,
            0
        )
        sys.exit(0)

if __name__ == "__main__":
    run_as_admin()
    root = tk.Tk()
    app = PortScanner(root)
    root.mainloop()