"""Themed Plotly charts. All series are provided by the calling view."""
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from app.components.presentation import palette
COLORS=['#E0521D','#8B1E45','#E79252','#BDA892','#FAC576']

def show(fig,key,height=300):
    p=palette(st.session_state.get('studio_theme','light'))
    if st.session_state.get('studio_theme')=='dark':
        remap=dict(zip(COLORS,['#FF9850','#F19AB0','#FFC15E','#C69A91','#FFDAA5']))
        for trace in fig.data:
            marker=getattr(trace,'marker',None)
            if marker is not None:
                color=getattr(marker,'color',None)
                if isinstance(color,str) and color in remap:marker.color=remap[color]
                colors=getattr(marker,'colors',None)
                if colors is not None:marker.colors=[remap.get(c,c) for c in colors]
            line=getattr(trace,'line',None)
            if line is not None and isinstance(line.color,str) and line.color in remap:line.color=remap[line.color]
    fig.update_layout(template='plotly_dark' if st.session_state.get('studio_theme')=='dark' else 'plotly_white',paper_bgcolor='rgba(0,0,0,0)',plot_bgcolor='rgba(0,0,0,0)',font=dict(color=p['--ink'],family='Segoe UI, Arial, sans-serif'),margin=dict(l=18,r=18,t=28,b=24),height=height,legend=dict(orientation='h',y=-.24),colorway=COLORS,hoverlabel=dict(bgcolor=p['--white'],font_color=p['--ink'],bordercolor=p['--border']))
    fig.update_xaxes(gridcolor=p['--line'],zeroline=False,tickfont_color=p['--muted'])
    fig.update_yaxes(gridcolor=p['--line'],zeroline=False,tickfont_color=p['--muted'])
    st.plotly_chart(fig,use_container_width=True,key=key,theme=None,config={'displaylogo':False})

def bars(frame,x,y,key):
    fig=px.bar(frame,x=x,y=y,color=x,color_discrete_sequence=COLORS,text_auto=True)
    fig.update_layout(showlegend=False);show(fig,key)

def scores(frame,key):
    fig=px.line(frame,x='window_end',y=['score','threshold'],color_discrete_sequence=[COLORS[0],COLORS[1]])
    fig.update_traces(line_width=2.4);show(fig,key)

def risk_position(assessment,key):
    """Illustrative product grid, actual assessment marker; not an OPA policy."""
    impact=assessment.get('impact');probability=assessment.get('probability')
    if not isinstance(impact,int) or not isinstance(probability,int) or not (1<=impact<=5 and 1<=probability<=5):
        st.info('Position du risque non disponible.');return
    p=palette(st.session_state.get('studio_theme','light'))
    axes=list(range(1,6));z=[[i*j for i in axes] for j in axes]
    fig=go.Figure(go.Heatmap(x=axes,y=axes,z=z,zmin=1,zmax=25,colorscale=[[0,p['--risk-low']],[.45,p['--matrix-gold']],[.72,p['--risk-mid']],[1,p['--risk-high']]],showscale=False,xgap=4,ygap=4,hovertemplate='Impact %{x} · Probabilité %{y}<br>Produit illustratif : %{z}<extra></extra>'))
    for y in axes:
        for x in axes:
            fig.add_annotation(x=x,y=y,text=str(x*y),showarrow=False,font={'color':p['--risk-text'],'size':13})
    fig.add_trace(go.Scatter(x=[impact],y=[probability],mode='markers',marker={'size':34,'symbol':'circle-open','color':p['--ink'],'line':{'width':3}},name='Position observée',hovertemplate='Position GRC observée<extra></extra>'))
    fig.update_xaxes(title='Impact',dtick=1,range=[.5,5.5]);fig.update_yaxes(title='Probabilité',dtick=1,range=[.5,5.5]);fig.update_layout(showlegend=False)
    st.caption('Grille illustrative 1–5 du contrat. La position entourée est l’évaluation GRC observée ; les couleurs ne sont pas une décision OPA.')
    show(fig,key,height=340)
