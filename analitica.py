import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns


df = pd.read_csv('embedded_system_network_security_dataset.csv', sep=',')
print("Dataset cargado correctamente!")
print(f"Total de registros: {len(df)}")

# ===== 1. ANÁLISIS DE ANOMALÍAS =====

# Crear columna is_anomaly desde 'label'
df['is_anomaly'] = df['label'] == 1.0

print("\nDistribución de tráfico:")
print(f"Normal (0): {(df['label'] == 0).sum()}")
print(f"Anómalo (1): {(df['label'] == 1).sum()}")
print(f"Porcentaje anómalo: {(df['is_anomaly'].sum() / len(df) * 100):.2f}%")

# ===== 2. IDENTIFICAR IPs SOSPECHOSAS =====

# Reconstruir IPs desde one-hot encoding
def get_src_ip(row):
    if row['src_ip_192.168.1.2']:
        return '192.168.1.2'
    elif row['src_ip_192.168.1.3']:
        return '192.168.1.3'
    else:
        return 'Unknown'

def get_dst_ip(row):
    if row['dst_ip_192.168.1.5']:
        return '192.168.1.5'
    elif row['dst_ip_192.168.1.6']:
        return '192.168.1.6'
    else:
        return 'Unknown'

df['src_ip'] = df.apply(get_src_ip, axis=1)
df['dst_ip'] = df.apply(get_dst_ip, axis=1)

print("\nTop IPs origen con más tráfico anómalo:")
anomalous_traffic = df[df['is_anomaly'] == True].copy()  # IMPORTANTE: .copy()
src_ip_anomalies = anomalous_traffic.groupby('src_ip').size().sort_values(ascending=False)
print(src_ip_anomalies)

print("\nTop IPs destino atacadas:")
dst_ip_anomalies = anomalous_traffic.groupby('dst_ip').size().sort_values(ascending=False)
print(dst_ip_anomalies)

# ===== 3. ANÁLISIS POR PROTOCOLO =====

def get_protocol(row):
    if row['protocol_type_TCP']:
        return 'TCP'
    elif row['protocol_type_UDP']:
        return 'UDP'
    else:
        return 'ICMP/Other'

# Aplicar a TODO el dataframe primero
df['protocol'] = df.apply(get_protocol, axis=1)

# Ahora sí, filtrar anomalías
anomalous_traffic = df[df['is_anomaly'] == True].copy()

print("\nAnomalías por protocolo:")
protocol_anomalies = anomalous_traffic['protocol'].value_counts()
print(protocol_anomalies)

# ===== 4. ANÁLISIS DE FLAGS TCP =====

def get_tcp_flag(row):
    if row['tcp_flags_SYN']:
        return 'SYN'
    elif row['tcp_flags_SYN-ACK']:
        return 'SYN-ACK'
    elif row['tcp_flags_FIN']:
        return 'FIN'
    else:
        return 'None'

df['tcp_flag'] = df.apply(get_tcp_flag, axis=1)
anomalous_traffic = df[df['is_anomaly'] == True].copy()

print("\nFlags TCP en tráfico anómalo:")
tcp_anomalies = anomalous_traffic[anomalous_traffic['protocol'] == 'TCP']
if len(tcp_anomalies) > 0:
    flag_distribution = tcp_anomalies['tcp_flag'].value_counts()
    print(flag_distribution)
else:
    print("No hay anomalías TCP")

# ===== 5. DETECCIÓN DE PICOS ANÓMALOS =====

print("\nAnálisis de picos de tráfico:")

# Estadísticas de packet_size
mean_size = df['packet_size'].mean()
std_size = df['packet_size'].std()
threshold_size = mean_size + 2 * std_size

print(f"Tamaño promedio de paquete: {mean_size:.4f}")
print(f"Desviación estándar: {std_size:.4f}")
print(f"Umbral (mean + 2*std): {threshold_size:.4f}")

# Paquetes con tamaño sospechoso
suspicious_size = df[df['packet_size'] > threshold_size]
print(f"Paquetes con tamaño > umbral: {len(suspicious_size)} ({len(suspicious_size)/len(df)*100:.1f}%)")

# Estadísticas de inter_arrival_time
mean_time = df['inter_arrival_time'].mean()
std_time = df['inter_arrival_time'].std()
threshold_time = mean_time + 2 * std_time

print(f"\nTiempo inter-arribo promedio: {mean_time:.4f}")
print(f"Umbral tiempo: {threshold_time:.4f}")

suspicious_time = df[df['inter_arrival_time'] > threshold_time]
print(f"Paquetes con tiempo > umbral: {len(suspicious_time)} ({len(suspicious_time)/len(df)*100:.1f}%)")

# ===== 6. CLASIFICACIÓN DE AMENAZAS =====

print("\nCLASIFICACIÓN DE AMENAZAS:")
print("="*80)

def classify_threat(row):
    """Clasifica el tipo de amenaza basado en características"""
    threat_type = "Unknown"
    severity = "Bajo"
    
    # DoS/DDoS: Alto volumen de paquetes
    if row['packet_count_5s'] > 0.7:
        threat_type = "DoS/DDoS"
        severity = "Alto"
    
    # Escaneo de puertos: Flags SYN
    elif row['tcp_flags_SYN'] and row['protocol_type_TCP']:
        threat_type = "Port Scanning"
        severity = "Medio"
    
    # Tráfico UDP sospechoso
    elif row['protocol_type_UDP'] and row['packet_size'] > 0.6:
        threat_type = "UDP Flood / Amplification"
        severity = "Alto"
    
    # Paquetes grandes (posible exfiltración)
    elif row['packet_size'] > 0.7:
        threat_type = "Data Exfiltration"
        severity = "Alto"
    
    # Acceso a puertos sensibles
    elif row['dst_port'] in [22, 23, 3389, 445]:
        threat_type = "Unauthorized Access Attempt"
        severity = "Alto"
    
    else:
        threat_type = "Anomalous Traffic"
        severity = "Medio"
    
    return pd.Series([threat_type, severity])

# Aplicar clasificación
anomalous_traffic[['threat_type', 'severity']] = anomalous_traffic.apply(classify_threat, axis=1)

print("\nDistribución de amenazas detectadas:")
threat_counts = anomalous_traffic['threat_type'].value_counts()
print(threat_counts)

print("\nDistribución por severidad:")
severity_counts = anomalous_traffic['severity'].value_counts()
print(severity_counts)

# ===== 7. CREAR RESUMEN DE EVENTOS CRÍTICOS =====

print("\nTOP 10 EVENTOS MÁS CRÍTICOS:")
print("="*80)

# Seleccionar eventos de alta severidad
critical_events = anomalous_traffic[anomalous_traffic['severity'] == 'Alto'].copy()

if len(critical_events) > 0:
    critical_events = critical_events.sort_values(
        by=['packet_size', 'packet_count_5s'], 
        ascending=False
    ).head(10)

    for idx, (i, row) in enumerate(critical_events.iterrows(), 1):
        print(f"\n🚨 Evento Crítico #{idx}")
        print(f"   Tipo de Amenaza: {row['threat_type']}")
        print(f"   Severidad: {row['severity']}")
        print(f"   IP Origen: {row['src_ip']} → IP Destino: {row['dst_ip']}")
        print(f"   Puerto: {row['src_port']} → {row['dst_port']}")
        print(f"   Protocolo: {row['protocol']} | Flag: {row['tcp_flag']}")
        print(f"   Tamaño paquete: {row['packet_size']:.4f}")
        print(f"   Paquetes en 5s: {row['packet_count_5s']:.4f}")
else:
    print("No se detectaron eventos de alta severidad")

# ===== 8. VISUALIZACIONES =====

fig, axes = plt.subplots(2, 3, figsize=(16, 10))

# 1. Distribución Normal vs Anómalo
df['label'].value_counts().plot(kind='bar', ax=axes[0,0], color=['#2ecc71', '#e74c3c'])
axes[0,0].set_title('Distribución: Normal vs Anómalo', fontsize=12, fontweight='bold')
axes[0,0].set_xlabel('Label (0=Normal, 1=Anómalo)')
axes[0,0].set_ylabel('Cantidad')
axes[0,0].set_xticklabels(['Normal', 'Anómalo'], rotation=0)

# 2. Tipos de amenazas
if len(threat_counts) > 0:
    threat_counts.plot(kind='barh', ax=axes[0,1], color='#e74c3c')
    axes[0,1].set_title('Tipos de Amenazas Detectadas', fontsize=12, fontweight='bold')
    axes[0,1].set_xlabel('Cantidad')

# 3. Severidad
severity_counts.plot(kind='pie', ax=axes[0,2], autopct='%1.1f%%', colors=['#f39c12', '#e74c3c'])
axes[0,2].set_title('Distribución por Severidad', fontsize=12, fontweight='bold')
axes[0,2].set_ylabel('')

# 4. Anomalías por Protocolo
protocol_anomalies.plot(kind='bar', ax=axes[1,0], color=['#3498db', '#9b59b6'])
axes[1,0].set_title('Anomalías por Protocolo', fontsize=12, fontweight='bold')
axes[1,0].set_xlabel('Protocolo')
axes[1,0].set_ylabel('Cantidad')
axes[1,0].set_xticklabels(axes[1,0].get_xticklabels(), rotation=45)

# 5. IPs origen con más anomalías
src_ip_anomalies.plot(kind='bar', ax=axes[1,1], color='#e74c3c')
axes[1,1].set_title('IPs Origen con más Anomalías', fontsize=12, fontweight='bold')
axes[1,1].set_xlabel('IP Origen')
axes[1,1].set_ylabel('Cantidad')
axes[1,1].set_xticklabels(axes[1,1].get_xticklabels(), rotation=45)

# 6. Top puertos destino atacados
top_dst_ports = anomalous_traffic['dst_port'].value_counts().head(10)
top_dst_ports.plot(kind='bar', ax=axes[1,2], color='#9b59b6')
axes[1,2].set_title('Top 10 Puertos Destino Atacados', fontsize=12, fontweight='bold')
axes[1,2].set_xlabel('Puerto')
axes[1,2].set_ylabel('Cantidad')

plt.tight_layout()
plt.savefig('analisis_completo_anomalias.png', dpi=300, bbox_inches='tight')
print("\nVisualización guardada: 'analisis_completo_anomalias.png'")

# ===== 9. EXPORTAR PARA AIOPS =====

# CSV con anomalías clasificadas para componente AIOps
anomalies_export = anomalous_traffic[[
    'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol', 'tcp_flag',
    'packet_size', 'packet_count_5s', 'inter_arrival_time',
    'threat_type', 'severity'
]].copy()

anomalies_export.to_csv('anomalias_detectadas.csv', index=False)
print(f"\nExportadas {len(anomalies_export)} anomalías a 'anomalias_detectadas.csv'")

# Resumen ejecutivo
print("\n" + "="*80)
print("RESUMEN EJECUTIVO")
print("="*80)
print(f"Total de registros analizados: {len(df)}")
print(f"Anomalías detectadas: {len(anomalous_traffic)} ({len(anomalous_traffic)/len(df)*100:.1f}%)")
print(f"Eventos de alta severidad: {len(anomalous_traffic[anomalous_traffic['severity']=='Alto'])}")
print(f"Eventos de media severidad: {len(anomalous_traffic[anomalous_traffic['severity']=='Medio'])}")
print(f"\nPrincipales amenazas:")
for threat, count in threat_counts.head(3).items():
    print(f"  - {threat}: {count} eventos")
print("\nANÁLISIS COMPLETADO - Listo para componente AIOps")
print("="*80)