# CyberDNA | Local static analysis lab

## Windows quick start
Extract the ZIP to a writable folder. Install 64-bit Python 3.12 with the Python launcher. Double-click start.bat. The first run needs Internet access to install packages. Keep the terminal open, visit http://127.0.0.1:8000 and enter the printed key. Ctrl+C stops the server. A restart rotates the key and retains history.

## Manual start from the project directory
Run each command in order. On Linux use python3.12 instead of py -3.12 and source .venv/bin/activate instead of the Windows activation line.

    py -3.12 -m venv .venv
    .venv\Scripts\activate.bat
    python -m pip install -r requirements.txt
    python -m unittest -v
    python app.py

## Five-minute demonstration
1. Load demo to generate five inert header and byte fixtures. Their two distributions simulate related records. No real malware is supplied.
2. Select Fixture 1. Compare SHA-256, byte distribution and similarity with Fixture 2 and Fixture 5. The graph links the open record to up to eight neighbors. Green edges indicate at least 95% cosine similarity. Select a match to inspect it.
3. Search by name, hash prefix or cluster. D means demo and C means uploaded. DBSCAN uses cosine distance 0.05 and minimum two points. Cluster identifiers can change when records change.
4. Export PDF for a readable summary or JSON for full features. PDF lines are shortened at 92 characters. Delete removes the record while retaining its hash in the audit log.
5. Compare two trusted Windows PE files of your own. Demo records stay separate. Duplicate hashes retain their original name and date.

## Training a family classifier
No pretrained model is included. Start with reviewed, independently labeled JSON exports from the same extractor. Do not train on demo fixtures. Third-party feature matrices such as EMBER use a different schema and cannot be imported directly. Make labels.csv in this folder using the following format, extending it with your actual files.

    path,label,group
    exports/a.json,benign,build1
    exports/b.json,family_A,lineage2

Use one consistent label per sample. Include benign examples if you expect that class. Put near duplicates, builds and variants from a shared lineage in the same group. Provide many independent groups per class, at least three, so each training fold contains all classes. Stop the server and run in the activated environment:

    python train.py labels.csv
    python app.py

Review evaluation.json for grouped three-fold cross-validation, per-class precision, recall, F1, accuracy, confusion matrix (actual rows, predicted columns) and mean same-label fraction among up to five nearest training samples. Keep an independent later collection for final validation. The fitted Random Forest always selects a known class. Its vote is not a calibrated probability or proof of maliciousness. Move local.joblib out of this folder and restart to disable predictions. Only load models you generated locally. Joblib files can execute code.

## Method and limitations
engine.py reads bounded DOS/PE offsets, sections and standard imports. Unsupported layouts may be rejected or incompletely parsed. Import descriptors are capped at 128 and functions at 4096. FeatureHasher maps named features to 4096 signed dimensions. Cosine similarity includes normalized byte frequencies, entropy, size, section metadata, bitness, DLL flag and API names. Hash collisions are possible. Common compilers, libraries or packing can distort similarity. The graph is not an evolutionary tree. Rule flags are descriptive and do not explain individual forest votes.

app.py serves index.html and the REST endpoints. Use X-Key with the terminal key. POST /analyze?name=file.exe takes raw binary, POST /demo creates fixtures, GET /history lists records, GET or DELETE /result/{sha} reads or removes one, GET /pdf/{sha} returns PDF. SQLite history.db stores metadata, features and audit entries in plaintext. Uploaded executable bytes are processed in memory and never deliberately saved or executed.

This is a single-user localhost prototype for small collections. Clustering can use quadratic memory. Use a disposable isolated lab for untrusted inputs. The Python parser runs in the API process without sandbox isolation. Keep the folder private and never expose the service publicly. No live malware execution, behavioral analysis, external reputation lookup, multi-user roles or cloud deployment is included.
