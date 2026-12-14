"""Generate a paginated PDF in memory. No temporary files, URLs or external fonts."""
from io import BytesIO
from xml.sax.saxutils import escape
from app.reporting import display,label


def pdf_bytes(report):
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, LongTable, TableStyle
    from reportlab.lib.units import mm
    buf=BytesIO(); plum=colors.HexColor('#5D3F4B'); orange=colors.HexColor('#B9380B'); muted=colors.HexColor('#665960'); border=colors.HexColor('#E5D5CD'); paper=colors.HexColor('#FBF6F2')
    ss=getSampleStyleSheet()
    ss.add(ParagraphStyle(name='RTitle',fontName='Helvetica-Bold',fontSize=25,leading=30,textColor=plum,spaceAfter=10))
    ss.add(ParagraphStyle(name='RSection',fontName='Helvetica-Bold',fontSize=13,leading=17,textColor=orange,spaceBefore=15,spaceAfter=7,keepWithNext=True))
    ss.add(ParagraphStyle(name='RBody',fontName='Helvetica',fontSize=9.5,leading=14,textColor=plum,spaceAfter=5,splitLongWords=True))
    ss.add(ParagraphStyle(name='RSmall',parent=ss['RBody'],fontSize=8,leading=11,textColor=muted))
    ss.add(ParagraphStyle(name='RCell',parent=ss['RBody'],fontSize=9,leading=12,spaceAfter=0))
    ss.add(ParagraphStyle(name='RHead',parent=ss['RCell'],fontName='Helvetica-Bold',textColor=colors.white))
    def p(x,style='RBody'):
        return Paragraph(escape(display(x)).replace('\n','<br/>'),ss[style])
    def table(headers,rows,widths):
        data=[[p(x,'RHead') for x in headers]]
        # Split very long narrative cells into bounded chunks to allow page breaks.
        for row in rows:
            vals=[display(v) for v in row]; chunks=[ [v[i:i+700] for i in range(0,len(v),700)] or [''] for v in vals]
            for i in range(max(map(len,chunks))):data.append([p(c[i] if i<len(c) else '','RCell') for c in chunks])
        t=LongTable(data,colWidths=widths,repeatRows=1,hAlign='LEFT',splitByRow=1)
        t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),plum),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,paper]),('VALIGN',(0,0),(-1,-1),'TOP'),('LEFTPADDING',(0,0),(-1,-1),9),('RIGHTPADDING',(0,0),(-1,-1),9),('TOPPADDING',(0,0),(-1,-1),7),('BOTTOMPADDING',(0,0),(-1,-1),7),('LINEBELOW',(0,1),(-1,-1),.35,border)]));return t
    doc=SimpleDocTemplate(buf,pagesize=A4,rightMargin=17*mm,leftMargin=17*mm,topMargin=23*mm,bottomMargin=20*mm,title='RESILIX AI - Rapport de traitement',author='RESILIX AI')
    w=doc.width; story=[p('DOSSIER DE PREUVES / USAGE INTERNE','RSmall'),p('Rapport de traitement','RTitle'),p(('Incident' if report['kind']=='incident' else 'Alerte')+' : '+report['id']),p('Généré en UTC : '+report['generated_at'],'RSmall'),table(['Identifiant / périmètre','Valeur'],[('Alerte',report['alert_id']),('Événement',report['event_id']),('Incidents corrélés',', '.join(report['incident_ids']) or 'Non établis dans le périmètre'),('Gravité SOC',report['severity']),('Simulation',report['simulation'])],[w*.34,w*.66]),p('01 / Parcours de traitement','RSection'),table(['Étape','État','Preuve / limite'],[[r['étape'],r['état'],r['preuve']] for r in report['steps']],[w*.30,w*.23,w*.47])]
    if report['dates']:
        story.extend([p('02 / Chronologie documentée','RSection'),p('Horodatages d’origine conservés ; les échéances sont distinctes des actions.','RSmall'),table(['Étape','Horodatage','Source'],[[r['étape'],r['date'],r['source']] for r in report['dates']],[w*.32,w*.36,w*.32])])
    story.append(p('03 / Détails et éléments de preuve','RSection'))
    for s in report['sections']:
        story.extend([p(s['title'],'RSection'),p(s['source'],'RSmall'),table(['Champ','Valeur observée'],[(label(k),v) for k,v in s['data'].items()],[w*.34,w*.66])])
    story.extend([p('04 / Sources et limites','RSection'),table(['Source','État'],[[r['source'],r['état']] for r in report['sources']],[w*.72,w*.28])])
    story.extend(p('• '+n) for n in report['notes'])
    def frame(c,d):
        c.saveState();width,height=A4;c.setFillColor(orange);c.rect(0,height-5*mm,width,5*mm,fill=1,stroke=0);c.setFont('Helvetica-Bold',10);c.setFillColor(plum);c.drawString(17*mm,height-14*mm,'RESILIX AI  /  STUDIO');c.setFont('Helvetica',8);c.setFillColor(muted);c.drawRightString(width-17*mm,height-14*mm,'RAPPORT DE TRAITEMENT');c.setStrokeColor(border);c.line(17*mm,15*mm,width-17*mm,15*mm);c.drawString(17*mm,10*mm,'Usage interne | Données observées et limites');c.drawRightString(width-17*mm,10*mm,f'Page {d.page}');c.restoreState()
    doc.build(story,onFirstPage=frame,onLaterPages=frame);return buf.getvalue()
