
import streamlit as st

st.set_page_config(
    page_title="CyberResilience BP",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ CyberResilience BP")
st.subheader("Plateforme intelligente de cyber-résilience bancaire")

st.info(
    "Prototype académique — environnement simulé, "
    "sans connexion aux infrastructures de Banque Populaire."
)

st.divider()

col1, col2, col3 = st.columns(3)

with col1:
    st.metric("Alertes SOC", 0)

with col2:
    st.metric("Risques identifiés", 0)

with col3:
    st.metric("Incidents critiques", 0)

st.divider()

st.subheader("Modules de la plateforme")

st.write("🔍 Détection des cyberattaques par IA")
st.write("🛡️ Gestion des risques et conformité GRC")
st.write("🔄 Continuité d'activité PCA/PRA")

st.success("Interface initiale opérationnelle.")
