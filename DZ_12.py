import pyshark
import matplotlib.pyplot as plt
import os
import asyncio
from datetime import datetime

# ЭТО РЕШАЕТ ПРОБЛЕМУ с Python 3.14!
asyncio.set_event_loop(asyncio.new_event_loop())

print("=" * 50)
print("ПРОСТОЙ DHCP АНАЛИЗАТОР")
print("=" * 50)

# Показываем текущую папку
current_dir = os.getcwd()
print(f"\nТекущая папка: {current_dir}")
print(f"Файлы в папке: {os.listdir('.')}")

# 1. Загружаем файл
print("\n[1] Загружаю dhcp.pcapng...")

try:
    cap = pyshark.FileCapture('dhcp.pcapng')
    print("✓ Файл загружен")
except Exception as e:
    print(f"✗ Ошибка загрузки: {e}")
    exit()

# 2. Собираем DHCP пакеты
print("\n[2] Анализирую пакеты...")

packets = []  # [время, тип, ip]
packet_count = 0

try:
    for packet in cap:
        packet_count += 1
        try:
            if hasattr(packet, 'dhcp'):
                # Время
                time = datetime.fromtimestamp(float(packet.sniff_timestamp)).strftime('%H:%M:%S')
                
                # Тип DHCP
                if hasattr(packet.dhcp, 'option_dhcp'):
                    type_code = int(packet.dhcp.option_dhcp)
                    types = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 5: "ACK"}
                    dhcp_type = types.get(type_code, f"TYPE{type_code}")
                else:
                    dhcp_type = "UNKNOWN"
                
                # Предлагаемый IP
                if hasattr(packet.dhcp, 'ip_your'):
                    offered_ip = packet.dhcp.ip_your
                else:
                    offered_ip = "0.0.0.0"
                
                packets.append([time, dhcp_type, offered_ip])
                print(f"  Найден DHCP: {time} - {dhcp_type} - {offered_ip}")
        except Exception as e:
            # Ошибка в пакете - пропускаем
            continue
except Exception as e:
    print(f"Ошибка при чтении: {e}")

print(f"\n✓ Всего пакетов в файле: {packet_count}")
print(f"✓ Найдено DHCP пакетов: {len(packets)}")

# Закрываем файл
try:
    cap.close()
except:
    pass

if len(packets) == 0:
    print("\n❌ DHCP пакетов не найдено!")
    print("Возможно файл пустой или это не DHCP дамп.")
    exit()

# 3. Показываем таблицу
print("\n[3] DHCP пакеты:")
print("-" * 45)
print(f"{'Время':<10} {'Тип':<10} {'IP адрес':<15}")
print("-" * 45)

for p in packets:
    print(f"{p[0]:<10} {p[1]:<10} {p[2]:<15}")

# 4. Сохраняем в файл
with open('dhcp_log.txt', 'w', encoding='utf-8') as f:
    f.write("Время\tТип\tIP адрес\n")
    for p in packets:
        f.write(f"{p[0]}\t{p[1]}\t{p[2]}\n")

print("\n[4] ✓ Лог сохранен в dhcp_log.txt")

# 5. ПРОСТАЯ ВИЗУАЛИЗАЦИЯ
print("\n[5] Рисую график...")

# Считаем сколько пакетов каждого типа
type_counts = {}
for p in packets:
    t = p[1]
    type_counts[t] = type_counts.get(t, 0) + 1

# Рисуем столбики
plt.figure(figsize=(10, 6))
bars = plt.bar(type_counts.keys(), type_counts.values(), color='skyblue')
plt.title("Типы DHCP пакетов", fontsize=16)
plt.xlabel("Тип пакета", fontsize=12)
plt.ylabel("Количество", fontsize=12)
plt.grid(True, axis='y', alpha=0.3)

# Добавляем цифры на столбики
for bar in bars:
    height = bar.get_height()
    plt.text(bar.get_x() + bar.get_width()/2., height,
             f'{int(height)}', ha='center', va='bottom', fontsize=11)

# Сохраняем
plt.tight_layout()
plt.savefig("dhcp_chart.png")
print("✓ График сохранен в dhcp_chart.png")
plt.show()

print("\n" + "=" * 50)
print("ГОТОВО!")
print("=" * 50)