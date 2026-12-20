from pathlib import Path
import sys, runpy
sys.path.insert(0, str(Path(__file__).resolve().parent))
runpy.run_path(str(Path(__file__).resolve().parent / 'score_path_worker.py'), run_name='__main__')
