import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from urllib.parse import urlsplit, parse_qsl, unquote
import re


def _split_fragment(text: str) -> list[str]:
    """按常见 URL 分隔符拆分字符串，并过滤空片段。"""
    if not text:
        return []
    parts = re.split(r"[\s\?&=#/:;,@!$\(\)\[\]\{\}\|\\\+\-\.]+", text)
    return [p for p in parts if p]


def tokenize_url(url: str) -> str:
    """
    将 URL 解析为词级片段：协议、域名、路径片段、参数键值、片段标识等。
    返回空格拼接后的 token 字符串，供 word-level TF-IDF 使用。
    """
    if not isinstance(url, str):
        return ""

    raw = url.strip()
    if not raw:
        return ""

    tokens = []
    try:
        parsed = urlsplit(raw)

        if parsed.scheme:
            tokens.append(parsed.scheme.lower())

        if parsed.netloc:
            netloc = parsed.netloc.lower()
            host = netloc.rsplit("@", 1)[-1].split(":", 1)[0]
            if host:
                tokens.extend(_split_fragment(host))

        if parsed.path:
            tokens.extend(_split_fragment(unquote(parsed.path.lower())))

        if parsed.query:
            query_tokens = []
            # 先按 key/value 解析，失败时回退到普通分隔
            for key, value in parse_qsl(parsed.query, keep_blank_values=True):
                query_tokens.extend(_split_fragment(unquote(key.lower())))
                query_tokens.extend(_split_fragment(unquote(value.lower())))
            if query_tokens:
                tokens.extend(query_tokens)
            else:
                tokens.extend(_split_fragment(unquote(parsed.query.lower())))

        if parsed.fragment:
            tokens.extend(_split_fragment(unquote(parsed.fragment.lower())))

    except Exception:
        # 遇到异常时退化为简单分割，避免中断训练/预测流程
        tokens.extend(_split_fragment(raw.lower()))

    return " ".join(tokens)

# 1. 读取数据
data = pd.read_csv("data.csv")  # 包含 url, label 两列
X_raw = data["url"].fillna("").astype(str)
y = data["label"].astype(int)

# 2. 文本特征：先进行 URL 分词，再用 word-level TF-IDF
X_tokens = X_raw.apply(tokenize_url)  #对URL应用分词函数，得到字符串列表
vectorizer = TfidfVectorizer(analyzer="word", token_pattern=r"(?u)\b\w+\b") 
X = vectorizer.fit_transform(X_tokens)  #用TfidfVectorizer将分词后的字符串转换为特征矩阵

# 3. 划分训练集 / 测试集
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# 4. 训练一个逻辑回归分类器
for C in [0.01, 0.1, 1, 10]:
    clf = LogisticRegression(max_iter=1000, C=C, class_weight="balanced")
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)
    print(C, classification_report(y_test, y_pred))

# 5. 写一个简单的预测函数
def predict_url(url: str):
    tokenized = tokenize_url(url)
    X_new = vectorizer.transform([tokenized])
    proba = clf.predict_proba(X_new)[0][1]  # 预测为“恶意”的概率
    label = 1 if proba >= 0.5 else 0
    return label, proba

if __name__ == "__main__":
    test_url = input("请输入要检测的 URL: ")
    label, proba = predict_url(test_url)
    print("预测结果:", "恶意" if label == 1 else "正常", "置信度:", proba)