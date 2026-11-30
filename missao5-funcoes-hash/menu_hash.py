import hashlib
import hmac as hmac_oficial
import itertools
import string
import subprocess
import sys
import time
from pathlib import Path

PASTA = Path(__file__).resolve().parent
sys.path.insert(0, str(PASTA))

import securedocs_hash as sh
from securedocs_hash import attacks
from securedocs_hash._base import MASK32, rotl32
from securedocs_hash.md5 import K as K_MD5, S as S_MD5
from securedocs_hash.sha2 import K256, IV256, _P
from securedocs_hash.sha3 import RC

SAIDA = PASTA / "experimentos" / "saida"

ALGORITMOS = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512",
              "sha3_224", "sha3_256", "sha3_384", "sha3_512"]

NOMES = {"md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
         "sha384": "SHA-384", "sha512": "SHA-512", "sha3_224": "SHA3-224",
         "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512"}

MENU = """
============================================================
  SecureDocs - Missão 5: Funções Hash
============================================================
  ENTENDENDO O HASH
    1 - Hash de uma palavra (todos os algoritmos)
    2 - Comparar duas palavras (efeito avalanche)
    3 - Verificar se um texto foi alterado
    4 - Tentar desfazer um hash (força bruta)

  POR DENTRO DOS ALGORITMOS
    5 - Preenchimento (padding)
    6 - MD5 passo a passo
    7 - SHA-1 passo a passo
    8 - SHA-256 e as constantes dos números primos
    9 - SHA-3 (esponja Keccak)

  EXPERIMENTO E ATAQUES
   10 - Contrato original x contrato modificado
   11 - Teste de avalanche com 200 mensagens
   12 - Ataque do aniversário (colisão em hash cortado)
   13 - Contratos diferentes com o mesmo hash (MD5 / SHA-1)
   14 - Ataque de extensão de comprimento x HMAC
   15 - Rodar os 16 testes da biblioteca

    0 - Sair
"""


def titulo(texto):
    print("\n" + "=" * 60)
    print("  " + texto)
    print("=" * 60)


def perguntar(pergunta, padrao):
    resposta = input(f"{pergunta} [Enter = {padrao}]: ").strip()

    if resposta == "":
        return str(padrao)

    return resposta


def perguntar_numero(pergunta, padrao):
    resposta = perguntar(pergunta, padrao)

    if not resposta.isdigit():
        raise ValueError(f"'{resposta}' nao e um numero inteiro")

    return int(resposta)


def bits_diferentes(hex_a, hex_b):
    return sum(bin(x ^ y).count("1") for x, y in zip(bytes.fromhex(hex_a), bytes.fromhex(hex_b)))


def confere(nome, nosso, oficial):
    print()
    print("  Nossa biblioteca :", nosso)
    print("  hashlib (oficial):", oficial)
    print("  Resultado        :", f"IGUAIS - {nome} implementado corretamente" if nosso == oficial else "DIFERENTES - ERRO")


def hash_palavra():
    titulo("Hash de uma palavra  |  entrada de qualquer tamanho -> saída fixa")
    texto = perguntar("Texto", "SecureDocs")
    dados = texto.encode("utf-8")

    print()
    print(f"  Texto: {texto!r} ({len(dados)} bytes)")
    print()
    iguais = True

    for alg in ALGORITMOS:
        nosso = sh.new(alg, dados).hexdigest()
        iguais = iguais and nosso == hashlib.new(alg, dados).hexdigest()
        print(f"  {NOMES[alg]:<9}({len(nosso) * 4:>3} bits): {nosso}")

    print()
    print("  Todos conferem com o hashlib (oficial)?", "SIM" if iguais else "NAO")
    print("  Não existe 'decifrar': o hash só vai em um sentido (veja a opção 4).")


def comparar_palavras():
    titulo("Efeito avalanche  |  muda 1 caractere -> muda ~50% do hash")
    texto_a = perguntar("Texto 1", "Valor: R$ 48.500,00")
    texto_b = perguntar("Texto 2", "Valor: R$ 98.500,00")
    dados_a, dados_b = texto_a.encode("utf-8"), texto_b.encode("utf-8")

    entrada = sum(bin(x ^ y).count("1") for x, y in zip(dados_a, dados_b)) + 8 * abs(len(dados_a) - len(dados_b))
    print()
    print(f"  Na entrada, os textos diferem em {entrada} bit(s).")

    for alg in ["md5", "sha256", "sha3_256"]:
        h1, h2 = sh.new(alg, dados_a).hexdigest(), sh.new(alg, dados_b).hexdigest()
        total = len(h1) * 4
        diff = bits_diferentes(h1, h2)
        print()
        print(f"  {NOMES[alg]}")
        print(f"    texto 1: {h1}")
        print(f"    texto 2: {h2}")
        print(f"    bits diferentes no hash: {diff} de {total} ({100 * diff / total:.1f}%)")


def verificar_alteracao():
    titulo("Verificação de integridade  |  o remetente guarda o hash, o destinatário confere")
    original = perguntar("Texto enviado", "Contrato: valor de R$ 48.500,00")
    guardado = sh.sha256(original.encode("utf-8")).hexdigest()
    print()
    print("  SHA-256 guardado pelo remetente:", guardado)
    print()
    recebido = perguntar("Texto recebido", "Contrato: valor de R$ 98.500,00")
    calculado = sh.sha256(recebido.encode("utf-8")).hexdigest()

    print()
    print("  SHA-256 guardado  :", guardado)
    print("  SHA-256 calculado :", calculado)
    print("  Resultado         :", "ÍNTEGRO - o texto é exatamente o mesmo" if sh.compare_digest(guardado, calculado)
          else "ALTERADO - o texto recebido é diferente do enviado")


def desfazer_hash():
    titulo("Tentar desfazer um hash  |  não existe decifrar: só dá para chutar")
    palavra = perguntar("Palavra secreta (até 3 letras minúsculas)", "sol").lower()

    if not (1 <= len(palavra) <= 3 and all(c in string.ascii_lowercase for c in palavra)):
        raise ValueError("use de 1 a 3 letras de a a z, sem acento (ex.: sol)")

    alvo = sh.sha256(palavra.encode()).hexdigest()
    print()
    print("  O atacante só conhece o hash:", alvo)
    print("  Testando todas as palavras: a, b, ..., aa, ab, ..., zzz")
    print()

    inicio = time.perf_counter()
    tentativas = 0

    for tamanho in range(1, 4):
        for letras in itertools.product(string.ascii_lowercase, repeat=tamanho):
            tentativas += 1
            chute = "".join(letras)

            if sh.sha256(chute.encode()).hexdigest() == alvo:
                tempo = time.perf_counter() - inicio
                por_segundo = tentativas / tempo
                print(f"  Encontrada: '{chute}' depois de {tentativas:,} tentativas em {tempo:.1f} s".replace(",", ".").replace(".", ",", 0))
                print()
                print("  E se a palavra fosse maior? Nesta mesma velocidade:")
                for descricao, total in [("6 letras minúsculas", 26 ** 6),
                                         ("8 letras minúsculas", 26 ** 8),
                                         ("12 caracteres (letras e números)", 62 ** 12)]:
                    print(f"    {descricao:<34}: {formatar_tempo(total / por_segundo)}")
                print(f"    {'um contrato inteiro':<34}: impossível (2^256 possibilidades)")
                return


def formatar_tempo(segundos):
    anos = segundos / 31_557_600

    if anos >= 1e9:
        return f"cerca de {anos / 1e9:.0f} bilhões de anos"
    if anos >= 1e6:
        return f"cerca de {anos / 1e6:.0f} milhões de anos"

    for nome, valor in [("anos", 31_557_600), ("dias", 86_400), ("horas", 3_600), ("minutos", 60)]:
        if segundos >= valor:
            return f"cerca de {segundos / valor:,.0f} {nome}".replace(",", ".")

    return f"cerca de {segundos:.0f} segundos"


def mostrar_bytes(dados):
    for i in range(0, len(dados), 16):
        print("    " + " ".join(f"{x:02x}" for x in dados[i:i + 16]))


def padding():
    titulo("Preenchimento (padding) de Merkle-Damgård")
    texto = perguntar("Texto", "abc")
    dados = texto.encode("utf-8")
    preenchimento = sh.MD5.padding(len(dados))
    total = dados + preenchimento

    print()
    print(f"  Mensagem: {len(dados)} bytes = {len(dados) * 8} bits")
    print(f"  + 0x80 (bit 1)  + {len(preenchimento) - 9} bytes 0x00  + 8 bytes com o tamanho ({len(dados) * 8} bits)")
    print(f"  Total: {len(total)} bytes = {len(total) // 64} bloco(s) de 64 bytes")
    print()
    mostrar_bytes(total)
    print()
    print("  A mesma regra vale para MD5, SHA-1 e SHA-2.")


def md5_passo_a_passo():
    titulo("MD5 passo a passo  |  64 passos em 4 rodadas (F, G, H, I)")
    texto = perguntar("Texto", "abc")
    dados = texto.encode("utf-8")
    bloco = (dados + sh.MD5.padding(len(dados)))[:64]
    M = [int.from_bytes(bloco[4 * i:4 * i + 4], "little") for i in range(16)]
    a, b, c, d = sh.MD5._IV

    print()
    print(f"  Início           : A={a:08x} B={b:08x} C={c:08x} D={d:08x}")
    rodadas = ["F (rodada 1)", "G (rodada 2)", "H (rodada 3)", "I (rodada 4)"]

    for i in range(64):
        if i < 16:
            f, g = (b & c) | (~b & d), i
        elif i < 32:
            f, g = (d & b) | (~d & c), (5 * i + 1) % 16
        elif i < 48:
            f, g = b ^ c ^ d, (3 * i + 5) % 16
        else:
            f, g = c ^ (b | (~d & MASK32)), (7 * i) % 16
        f = (f + a + K_MD5[i] + M[g]) & MASK32
        a, d, c = d, c, b
        b = (b + rotl32(f, S_MD5[i])) & MASK32

        if i % 16 == 15:
            print(f"  Após {rodadas[i // 16]:<12}: A={a:08x} B={b:08x} C={c:08x} D={d:08x}")

    print()
    print(f"  Constantes K[i] = |sen(i+1)| x 2^32 -> K[0]={K_MD5[0]:08x}, K[1]={K_MD5[1]:08x}")
    if len(dados) > 55:
        print("  (o texto ocupa mais de um bloco; acima aparece só o primeiro)")
    confere("MD5", sh.md5(dados).hexdigest(), hashlib.md5(dados).hexdigest())


def sha1_passo_a_passo():
    titulo("SHA-1 passo a passo  |  16 palavras viram 80")
    texto = perguntar("Texto", "abc")
    dados = texto.encode("utf-8")
    bloco = (dados + sh.SHA1.padding(len(dados)))[:64]
    W = [int.from_bytes(bloco[4 * i:4 * i + 4], "big") for i in range(16)]

    for t in range(16, 80):
        W.append(rotl32(W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16], 1))

    print()
    print("  W[0..3]   (vêm do texto):", " ".join(f"{w:08x}" for w in W[:4]))
    print("  W[16..19] (calculadas)  :", " ".join(f"{w:08x}" for w in W[16:20]))
    print(f"  ... até W[79] = {W[79]:08x}  ->  80 passos de compressão")
    confere("SHA-1", sh.sha1(dados).hexdigest(), hashlib.sha1(dados).hexdigest())


def sha256_constantes():
    titulo("SHA-256  |  constantes calculadas a partir dos números primos")
    texto = perguntar("Texto", "abc")
    dados = texto.encode("utf-8")

    print()
    print("  Primo   Raiz cúbica     K[t] = parte fracionária x 2^32")
    for t in range(4):
        print(f"  {_P[t]:>5}   {_P[t] ** (1 / 3):.10f}    {K256[t]:08x}")
    print("  ... 64 constantes, uma para cada passo")
    print()
    print("  Primo   Raiz quadrada   valor inicial H[t]")
    for t in range(2):
        print(f"  {_P[t]:>5}   {_P[t] ** 0.5:.10f}    {IV256[t]:08x}")
    confere("SHA-256", sh.sha256(dados).hexdigest(), hashlib.sha256(dados).hexdigest())


def sha3_esponja():
    titulo("SHA-3  |  construção esponja sobre Keccak-f[1600]")
    texto = perguntar("Texto", "abc")
    dados = texto.encode("utf-8")

    print()
    print("  Estado de 1600 bits = taxa r (entra e sai) + capacidade c (nunca sai)")
    print("  Variante    r (bits)   c (bits)")
    for nome, classe in [("SHA3-256", sh.SHA3_256), ("SHA3-512", sh.SHA3_512), ("SHAKE128", sh.SHAKE128)]:
        print(f"  {nome:<10}  {classe.rate * 8:>6}     {1600 - classe.rate * 8:>6}")
    print()
    print("  24 rodadas de theta, rho, pi, chi e iota")
    print("  Constantes de iota (LFSR):", ", ".join(f"{rc:016x}" for rc in RC[:3]), "...")
    confere("SHA3-256", sh.sha3_256(dados).hexdigest(), hashlib.sha3_256(dados).hexdigest())


def contratos():
    titulo("Experimento  |  contrato.pdf x contrato_modificado.pdf (1 caractere trocado)")
    original = SAIDA / "contrato.pdf"
    modificado = SAIDA / "contrato_modificado.pdf"

    if not original.exists() or not modificado.exists():
        raise ValueError("rode antes: python experimentos/experimento_missao5.py")

    a, b = original.read_bytes(), modificado.read_bytes()
    posicoes = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]

    print()
    print(f"  Tamanho dos dois arquivos: {len(a)} bytes")
    for p in posicoes:
        print(f"  Byte {p}: '{chr(a[p])}' virou '{chr(b[p])}'  (R$ 48.500,00 -> R$ 98.500,00)")

    for alg in ["md5", "sha1", "sha256", "sha3_256"]:
        h1, h2 = sh.hash_file(original, alg), sh.hash_file(modificado, alg)
        diff = bits_diferentes(h1, h2)
        print()
        print(f"  {NOMES[alg]}")
        print(f"    original  : {h1}")
        print(f"    modificado: {h2}")
        print(f"    {diff} de {len(h1) * 4} bits diferentes ({100 * diff / (len(h1) * 4):.1f}%) -> DOCUMENTO ALTERADO")


def avalanche():
    titulo("Teste de avalanche  |  200 mensagens, 1 bit invertido em cada")
    print()
    print("  Algoritmo   média de bits alterados")

    for alg in ["md5", "sha1", "sha256", "sha3_256"]:
        r = attacks.avalanche(alg, trials=200)
        print(f"  {NOMES[alg]:<10}  {r['media_bits']:6.1f} de {r['bits_saida']} = {r['media_pct']:.1f}%   "
              f"(mín {r['min']}, máx {r['max']})")
    print()
    print("  O ideal é 50%. Repare: MD5 e SHA-1 também passam neste teste.")


def aniversario():
    titulo("Ataque do aniversário  |  colisão em ~1,25 x 2^(n/2) tentativas")
    bits = perguntar_numero("Cortar o SHA-256 em quantos bits (16 a 28)", 24)

    if not 8 <= bits <= 28:
        raise ValueError("escolha entre 8 e 28 bits")

    r = attacks.birthday_attack("sha256", bits)
    print()
    print(f"  Mensagem 1 : {r['msg1']}")
    print(f"  Mensagem 2 : {r['msg2']}")
    print(f"  Hash cortado em {bits} bits das duas: {r['hash_truncado']}  <- COLISÃO")
    print()
    print(f"  Tentativas até a colisão : {r['tentativas']:,}".replace(",", "."))
    print(f"  Previsto pela fórmula    : {r['esperado']:,}".replace(",", "."))
    print(f"  Força bruta (pré-imagem) : {2 ** bits:,}".replace(",", "."))
    print(f"  Tempo                    : {r['tempo_s']} s")


def colisoes():
    titulo("Contratos diferentes com o mesmo hash  |  colisões reais")
    tipo = perguntar("Qual colisão (md5 ou sha1)", "md5").lower()

    if tipo not in ("md5", "sha1"):
        raise ValueError("digite md5 ou sha1")

    pasta = SAIDA / "colisoes"
    for letra in "AB":
        caminho = pasta / f"contrato_{tipo}_{letra}.bin"
        dados = caminho.read_bytes()
        print()
        print(f"  Contrato {letra} ({caminho.name})")
        print(f"    mostra   : {attacks.read_colliding_file(dados)}")
        for alg in ["md5", "sha1", "sha256"]:
            print(f"    {NOMES[alg]:<8} : {sh.new(alg, dados).hexdigest()}")

    print()
    print(f"  Valores diferentes, {NOMES[tipo]} IGUAL nos dois, SHA-256 diferente.")


def extensao():
    titulo("Ataque de extensão de comprimento  |  tag = H(segredo || mensagem)")
    segredo = b"S3cr3t0-d0-S3rv1d0r!"
    mensagem = b"usuario=cliente42&doc=contrato.pdf&acao=ler"
    extra = b"&acao=excluir"
    tag = sh.sha256(segredo + mensagem).hexdigest()

    print()
    print("  O atacante vê a mensagem:", mensagem.decode())
    print("  e a tag (SHA-256)       :", tag)
    print(f"  Ele NÃO sabe o segredo, só que ele tem {len(segredo)} bytes.")

    forjada, tag_forjada = attacks.length_extension(sh.SHA256, bytes.fromhex(tag), len(segredo), mensagem, extra)
    cola = len(forjada) - len(mensagem) - len(extra)
    print()
    print("  Mensagem forjada:", mensagem.decode())
    print(f"                    + {cola} bytes de padding")
    print("                    +", extra.decode())
    print("  Tag forjada     :", tag_forjada.hex())

    aceita = sh.sha256(segredo + forjada).digest() == tag_forjada
    print()
    print("  O servidor aceita a mensagem forjada?", "SIM - ataque funcionou" if aceita else "NAO")

    tag_hmac = sh.HMAC(segredo, mensagem).digest()
    forjada2, tag2 = attacks.length_extension(sh.SHA256, tag_hmac, len(segredo), mensagem, extra)
    aceita_hmac = hmac_oficial.compare_digest(sh.HMAC(segredo, forjada2).digest(), tag2)
    print("  E se o servidor usasse HMAC-SHA-256?", "aceita" if aceita_hmac else "NAO aceita - HMAC resiste")


def testes():
    titulo("Testes da biblioteca  |  vetores oficiais + comparação com o hashlib")
    subprocess.run([sys.executable, str(PASTA / "tests" / "test_hashes.py")], check=False)


OPCOES = {
    "1": hash_palavra,
    "2": comparar_palavras,
    "3": verificar_alteracao,
    "4": desfazer_hash,
    "5": padding,
    "6": md5_passo_a_passo,
    "7": sha1_passo_a_passo,
    "8": sha256_constantes,
    "9": sha3_esponja,
    "10": contratos,
    "11": avalanche,
    "12": aniversario,
    "13": colisoes,
    "14": extensao,
    "15": testes,
}


def main():
    while True:
        print(MENU)
        escolha = input("Escolha uma opção: ").strip()

        if escolha == "0":
            break

        if escolha not in OPCOES:
            print("Opção inválida.")
            continue

        try:
            OPCOES[escolha]()
        except (ValueError, FileNotFoundError) as erro:
            print("\n  ERRO:", erro)

        input("\nPressione Enter para voltar ao menu...")


if __name__ == "__main__":
    main()
