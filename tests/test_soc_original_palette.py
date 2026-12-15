from pathlib import Path
import ast

ROOT=Path(__file__).resolve().parents[1]

def test_original_palette_reused():
    source=(ROOT/'app/soc_live.py').read_text(encoding='utf-8')
    ast.parse(source)
    assert 'palette_css(theme)' in source
    assert 'from app.components.identity import brand' in source
    assert 'studio_chart(fig,key,height=height)' in source
    assert "key='studio_theme'" in source
    assert "st.session_state['studio_theme']='light'" in source
    assert 'var(--selected)' in source
    assert '#0b1220' not in source and '#2dd4bf' not in source
    for filename in ('soc_live.py','science.py'):
        tree=ast.parse((ROOT/'app'/filename).read_text(encoding='utf8'))
        charts=[n for n in ast.walk(tree) if isinstance(n,ast.Call)
                and isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name)
                and n.func.value.id=='px']
        assert charts
        for chart in charts:
            assert any(k.arg=='color_discrete_sequence' and isinstance(k.value,ast.Name)
                       and k.value.id=='COLORS' for k in chart.keywords)

def test_launcher_respects_project_config():
    source=(ROOT/'app/launch_soc_live.py').read_text(encoding='utf-8')
    ast.parse(source)
    assert '--theme.' not in source
    assert 'app/soc_live.py' in source
