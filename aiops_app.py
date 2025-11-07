import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import json

# Intentar importar Gemini
try:
    import google.generativeai as genai
    GEMINI_AVAILABLE = True
except ImportError:
    GEMINI_AVAILABLE = False

# Configuración de la página
st.set_page_config(
    page_title="🛡️ AIOps Security Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Estilos CSS personalizados
st.markdown("""
<style>
    .main-header {
        font-size: 3rem;
        font-weight: bold;
        color: #e74c3c;
        text-align: center;
        margin-bottom: 2rem;
    }
    .metric-card {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        padding: 1.5rem;
        border-radius: 10px;
        color: white;
        text-align: center;
    }
    .alert-box {
        background-color: #fff3cd;
        border-left: 5px solid #ffc107;
        padding: 1rem;
        margin: 1rem 0;
        border-radius: 5px;
    }
    .critical-alert {
        background-color: #f8d7da;
        border-left: 5px solid #dc3545;
        padding: 1rem;
        margin: 1rem 0;
        border-radius: 5px;
    }
</style>
""", unsafe_allow_html=True)


# Cargar datos
@st.cache_data
def load_data():
    try:
        df = pd.read_csv('anomalias_detectadas.csv')
        return df
    except FileNotFoundError:
        st.error("⚠️ No se encontró el archivo 'anomalias_detectadas.csv'")
        st.info("Ejecuta primero el script de análisis: python analitica.py")
        st.stop()

if analyze_button:
    df = load_data()

# Sidebar - Filtros
st.sidebar.header("🔍 Filtros")
severity_filter = st.sidebar.multiselect(
    "Severidad",
    options=df['severity'].unique(),
    default=df['severity'].unique()
)

protocol_filter = st.sidebar.multiselect(
    "Protocolo",
    options=df['protocol'].unique(),
    default=df['protocol'].unique()
)

threat_filter = st.sidebar.multiselect(
    "Tipo de Amenaza",
    options=df['threat_type'].unique(),
    default=df['threat_type'].unique()
)

# Aplicar filtros
df_filtered = df[
    (df['severity'].isin(severity_filter)) &
    (df['protocol'].isin(protocol_filter)) &
    (df['threat_type'].isin(threat_filter))
]

# Métricas principales
col1, col2, col3, col4 = st.columns(4)

with col1:
    st.metric(
        label="🚨 Anomalías Detectadas",
        value=len(df_filtered),
        delta=f"{len(df_filtered)/len(df)*100:.1f}% del total"
    )

with col2:
    critical_count = len(df_filtered[df_filtered['severity'] == 'Alto'])
    st.metric(
        label="🔴 Críticas",
        value=critical_count,
        delta=f"{critical_count/len(df_filtered)*100:.1f}%" if len(df_filtered) > 0 else "0%"
    )

with col3:
    unique_ips = df_filtered['src_ip'].nunique()
    st.metric(
        label="🌐 IPs Sospechosas",
        value=unique_ips
    )

with col4:
    top_threat = df_filtered['threat_type'].value_counts().index[0] if len(df_filtered) > 0 else "N/A"
    st.metric(
        label="⚠️ Amenaza Principal",
        value=top_threat
    )

st.markdown("---")

# Sección de visualizaciones
col1, col2 = st.columns(2)

with col1:
    st.subheader("📊 Distribución por Severidad")
    severity_counts = df_filtered['severity'].value_counts()
    fig_severity = px.pie(
        values=severity_counts.values,
        names=severity_counts.index,
        color=severity_counts.index,
        color_discrete_map={'Alto': '#e74c3c', 'Medio': '#f39c12', 'Bajo': '#3498db'}
    )
    fig_severity.update_traces(textposition='inside', textinfo='percent+label')
    st.plotly_chart(fig_severity, use_container_width=True)

with col2:
    st.subheader("🎯 Tipos de Amenazas")
    threat_counts = df_filtered['threat_type'].value_counts()
    fig_threats = px.bar(
        x=threat_counts.values,
        y=threat_counts.index,
        orientation='h',
        color=threat_counts.values,
        color_continuous_scale='Reds'
    )
    fig_threats.update_layout(showlegend=False, xaxis_title="Cantidad", yaxis_title="")
    st.plotly_chart(fig_threats, use_container_width=True)

# Gráfico de protocolos
st.subheader("📡 Anomalías por Protocolo")
protocol_counts = df_filtered['protocol'].value_counts()
fig_protocol = px.bar(
    x=protocol_counts.index,
    y=protocol_counts.values,
    color=protocol_counts.index,
    color_discrete_sequence=['#3498db', '#9b59b6', '#e67e22']
)
fig_protocol.update_layout(showlegend=False, xaxis_title="Protocolo", yaxis_title="Cantidad")
st.plotly_chart(fig_protocol, use_container_width=True)

# Top IPs atacantes
st.subheader("🔴 Top 10 IPs Origen Sospechosas")
top_ips = df_filtered['src_ip'].value_counts().head(10)
fig_ips = px.bar(
    x=top_ips.values,
    y=top_ips.index,
    orientation='h',
    text=top_ips.values
)
fig_ips.update_traces(texttemplate='%{text}', textposition='outside')
fig_ips.update_layout(xaxis_title="Número de Ataques", yaxis_title="IP Origen")
st.plotly_chart(fig_ips, use_container_width=True)

st.markdown("---")

# Sección de análisis con IA
st.header("🤖 Análisis AIOps con IA Generativa (Gemini)")

# Crear prompt para IA
def create_ai_prompt(events_df):
    """Genera un prompt estructurado para análisis de IA"""
    
    # Seleccionar los 5 eventos más críticos
    critical_events = events_df[events_df['severity'] == 'Alto'].head(5)
    
    if len(critical_events) == 0:
        critical_events = events_df.head(5)
    
    prompt = f"""Eres un analista senior de ciberseguridad especializado en AIOps (Artificial Intelligence for IT Operations). Analiza los siguientes eventos de seguridad detectados en la red y proporciona un análisis completo y profesional.

CONTEXTO DEL SISTEMA:
- Red corporativa empresarial
- Infraestructura crítica en producción
- Detección mediante machine learning y análisis de patrones

RESUMEN GENERAL DE ANOMALÍAS:
- Total de anomalías detectadas: {len(events_df)}
- Eventos críticos (severidad alta): {len(events_df[events_df['severity'] == 'Alto'])}
- Eventos de severidad media: {len(events_df[events_df['severity'] == 'Medio'])}
- IPs únicas involucradas: {events_df['src_ip'].nunique()}
- Protocolo más afectado: {events_df['protocol'].value_counts().index[0]}
- Tipo de amenaza más común: {events_df['threat_type'].value_counts().index[0]}

DISTRIBUCIÓN DE AMENAZAS:
{events_df['threat_type'].value_counts().to_string()}

EVENTOS CRÍTICOS DETALLADOS:
"""
    
    for idx, (i, row) in enumerate(critical_events.iterrows(), 1):
        prompt += f"""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
EVENTO CRÍTICO #{idx}:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
• Tipo de Amenaza: {row['threat_type']}
• Nivel de Severidad: {row['severity']}
• IP Origen: {row['src_ip']} 
• IP Destino: {row['dst_ip']}
• Puerto Origen: {row['src_port']}
• Puerto Destino: {row['dst_port']}
• Protocolo: {row['protocol']}
• Flag TCP: {row['tcp_flag']}
• Tamaño de paquete (normalizado): {row['packet_size']:.4f}
• Paquetes en ventana 5s: {row['packet_count_5s']:.4f}
• Tiempo inter-arribo: {row['inter_arrival_time']:.4f}
"""
    
    prompt += """

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ANÁLISIS REQUERIDO (FORMATO PROFESIONAL):
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Proporciona un análisis exhaustivo en formato Markdown con las siguientes secciones:

## 🎯 1. EVALUACIÓN DE RIESGO
- Analiza la criticidad global de los eventos
- Evalúa el impacto potencial en la infraestructura
- Clasifica el nivel de riesgo: CRÍTICO / ALTO / MEDIO / BAJO
- Identifica si hay indicadores de ataque coordinado o sistemático

## 🔍 2. ANÁLISIS DETALLADO DE AMENAZAS
Para cada tipo de amenaza principal:
- Explica qué es y cómo funciona el ataque
- Identifica los vectores de ataque observados
- Analiza los patrones de comportamiento detectados
- Indica posibles objetivos del atacante

## 🚨 3. INDICADORES DE COMPROMISO (IOCs)
- Lista las IPs maliciosas que deben ser bloqueadas inmediatamente
- Identifica puertos y protocolos sospechosos
- Señala patrones anómalos en el tráfico
- Menciona posibles técnicas MITRE ATT&CK relacionadas

## ⚡ 4. RECOMENDACIONES INMEDIATAS (PRÓXIMAS 24 HORAS)
Proporciona 5-7 acciones específicas y accionables:
- Bloqueos de firewall
- Ajustes de configuración
- Investigaciones forenses necesarias
- Alertas a equipos específicos
- Aumento de monitoreo en sistemas críticos

## 🛡️ 5. PLAN DE MITIGACIÓN A CORTO PLAZO (PRÓXIMA SEMANA)
- Medidas preventivas específicas
- Configuraciones de seguridad recomendadas
- Actualizaciones necesarias
- Mejoras en la detección

## 📊 6. ESTRATEGIA A LARGO PLAZO
- Mejoras arquitectónicas
- Implementación de controles adicionales
- Capacitación requerida
- Inversiones en seguridad recomendadas

## 📈 7. MÉTRICAS Y KPIs
- MTTD (Mean Time To Detect) estimado
- Superficie de ataque actual
- Nivel de exposición
- Prioridad de respuesta (P0/P1/P2/P3)

IMPORTANTE: 
- Sé específico y técnico pero claro
- Usa terminología de ciberseguridad profesional
- Basa tu análisis EXCLUSIVAMENTE en los datos proporcionados
- Proporciona recomendaciones accionables, no genéricas
- Usa emojis para mejorar la legibilidad
- Formatea todo en Markdown profesional
"""
    
    return prompt

# Mostrar prompt
with st.expander("📝 Ver Prompt enviado a Gemini AI"):
    prompt_text = create_ai_prompt(df_filtered)
    st.code(prompt_text, language="text")
    st.info(f"📏 Longitud del prompt: {len(prompt_text)} caracteres")


api_key = st.sidebar.text_input(
    "🔑 Ingresa tu API Key de Gemini",
    type="password",
    key="gemini_api_key",
    help="Obtén tu API Key en https://aistudio.google.com/app/apikey"

)


# =========================
# 🤖 Botón para generar análisis
# =========================
col1, col2, col3 = st.columns([1, 2, 1])
with col2:
    analyze_button = st.button("🤖 Generar Análisis con Gemini AI", use_container_width=True, type="primary")




if analyze_button:
    if 'gemini_api_key' not in st.session_state:
        st.warning("⚠️ Por favor ingresa tu API Key de Gemini en la barra lateral antes de continuar.")
        st.stop()

    # Crear contenedores para mostrar progreso
    status_container = st.empty()
    progress_bar = st.progress(0)

    try:
        # Paso 1: Configurar
        status_container.info("🔧 Paso 1/4: Configurando Gemini AI...")
        progress_bar.progress(25)
        genai.configure(api_key=st.session_state['gemini_api_key'])

        # Paso 2: Crear modelo
        status_container.info("🤖 Paso 2/4: Inicializando modelo gemini-pro...")
        progress_bar.progress(50)
        model = genai.GenerativeModel('gemini-2.5-flash')

        # Paso 3: Crear prompt
        status_container.info("📝 Paso 3/4: Creando prompt con datos de anomalías...")
        progress_bar.progress(60)
        prompt_text = create_ai_prompt(df_filtered)

        # Configurar parámetros de generación
        generation_config = {
            'temperature': 0.7,
            'top_p': 0.95,
            'top_k': 40,
            'max_output_tokens': 8192,
        }

        # Paso 4: Llamar a Gemini
        status_container.warning("⏳ Paso 4/4: Generando análisis con IA... (puede tomar hasta 60 segundos)")
        progress_bar.progress(75)

        # Realizar la llamada a la API
        try:
            response = model.generate_content(
                prompt_text,
                generation_config=generation_config,
                request_options={'timeout': 120}
            )
            progress_bar.progress(90)

            # Validar si el modelo devolvió texto
            if response and hasattr(response, "candidates") and response.candidates:
                first_candidate = response.candidates[0]
                if first_candidate.content.parts:
                    ai_response = first_candidate.content.parts[0].text
                else:
                    ai_response = "⚠️ El modelo no devolvió texto en esta respuesta."
            elif hasattr(response, "text") and response.text:
                ai_response = response.text
            else:
                ai_response = "⚠️ No se recibió contenido de respuesta del modelo."
            
            progress_bar.progress(100)

        except Exception as e:
            raise Exception(f"Error al generar contenido: {str(e)}")

        st.session_state['ai_analysis'] = ai_response
        st.session_state['analysis_timestamp'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        # Limpiar indicadores
        status_container.empty()
        progress_bar.empty()

        st.success(f"✅ Análisis completado con Gemini AI ({st.session_state['analysis_timestamp']})")
        st.markdown("---")
        st.markdown("## 📋 Informe de Análisis AIOps")
        st.markdown(ai_response)
        st.markdown("---")

    except Exception as e:
        status_container.empty()
        progress_bar.empty()
        st.error(f"❌ Error al conectar con Gemini: {str(e)}")

st.markdown("---")

# Tabla de eventos detallados
st.header("📋 Eventos Detallados")
st.dataframe(
    df_filtered[[
        'threat_type', 'severity', 'src_ip', 'dst_ip', 
        'protocol', 'src_port', 'dst_port', 'packet_size'
    ]].sort_values('severity', ascending=False),
    use_container_width=True,
    height=400
)

