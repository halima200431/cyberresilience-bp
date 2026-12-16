"""Frozen Gradient Boosting import must not require PyTorch."""
import subprocess
import sys
from pathlib import Path

def test_frozen_inference_without_torch():
    code = """
import sys
import importlib.abc
class NoTorch(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'torch' or fullname.startswith('torch.'):
            raise ImportError('PyTorch deliberately unavailable')
sys.meta_path.insert(0, NoTorch())
from inference_v81 import InferenceV81
engine = InferenceV81()
assert engine.model.n_features_in_ == 56
assert not any(k == 'torch' or k.startswith('torch.') for k in sys.modules)
"""
    subprocess.run([sys.executable, "-c", code], cwd=Path(__file__).resolve().parents[1],
                   check=True, timeout=60)
