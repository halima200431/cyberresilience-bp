"""Shared presentation components with scoped filtering and explicit empty states."""
import pandas as pd
import streamlit as st

def filter_rows(rows,query='',field='Tous',value='Tous',start=None,end=None):
    result=[]
    for row in rows:
        if field!='Tous' and value!='Tous' and str(row.get(field,''))!=value:continue
        if query and query.casefold() not in ' '.join(str(v) for v in row.values()).casefold():continue
        if start or end:
            stamp=pd.to_datetime(row.get('timestamp',row.get('window_end')),errors='coerce',utc=True)
            if pd.isna(stamp):continue
            date=stamp.date()
            if start and date<start:continue
            if end and date>end:continue
        result.append(row)
    return result

def data_table(rows,key='data',details=False):
    if not rows:
        st.info('Aucune observation disponible pour cette sélection.');return
    with st.expander('Rechercher et filtrer',expanded=False,icon=':material/filter_list:'):
        c=st.columns([2,1,1])
        query=c[0].text_input('Identifiant ou texte',key=key+'_search')
        fields=[f for f in ['detector','service_id','severity','predicted_label'] if any(f in r for r in rows)]
        field=c[1].selectbox('Champ',['Tous',*fields],key=key+'_field')
        values=sorted({str(r.get(field,'')) for r in rows}) if field!='Tous' else []
        value=c[2].selectbox('Valeur',['Tous',*values],key=key+'_value')
        dated=st.checkbox('Limiter les dates d’origine',key=key+'_dated')
        start=end=None
        if dated:
            d=st.columns(2);start=d[0].date_input('Du',key=key+'_start');end=d[1].date_input('Au',key=key+'_end')
            if start>end:st.warning('La date de fin précède la date de début.');return
    selected=filter_rows(rows,query,field,value,start,end)
    st.caption(f'{len(selected)} résultat(s) dans les données chargées · filtres locaux à cette page')
    if not selected:st.info('Aucun résultat ne correspond aux filtres.');return
    st.dataframe(pd.DataFrame(selected),use_container_width=True,hide_index=True)
    if details:
        choice=st.selectbox('Détail de l’observation',range(len(selected)),format_func=lambda i:str(selected[i].get('alert_id',selected[i].get('score_id',i+1))),key=key+'_detail')
        with st.expander('Message source et provenance',icon=':material/data_object:'):st.json(selected[choice])

def metrics(items):
    for col,(label,value) in zip(st.columns(len(items)),items):col.metric(label,value)
