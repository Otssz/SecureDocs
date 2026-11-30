import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import securedocs_hash as sh
from securedocs_hash.attacks import read_colliding_file

for caminho in sys.argv[1:]:
    dados = Path(caminho).read_bytes()
    print(f"\n=== {caminho} ({len(dados)} bytes) ===")
    print("Conteúdo exibido:", read_colliding_file(dados))
    for alg in ["md5", "sha1", "sha256", "sha3_256"]:
        print(f"  {alg:<9} {sh.new(alg, dados).hexdigest()}")
