import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report
import joblib
import re
from urllib.parse import urlsplit, parse_qsl, unquote
from sklearn.feature_extraction.text import TfidfVectorizer

# ========== 1. 自定义分词器（可插拔到 Pipeline 中） ==========
class URLTokenizer(BaseEstimator, TransformerMixin):
    """将 URL 转换为空格分隔的 token 字符串，供 TfidfVectorizer 使用。"""
    def _split_fragment(self, text):
        if not text:
            return []
        parts = re.split(r"[\s\?&=#/:;,@!$\(\)\[\]\{\}\|\\\+\-\.]+", text)
        return [p for p in parts if p]

    def tokenize_url(self, url):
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
                    tokens.extend(self._split_fragment(host))
            if parsed.path:
                tokens.extend(self._split_fragment(unquote(parsed.path.lower())))
            if parsed.query:
                query_tokens = []
                for key, value in parse_qsl(parsed.query, keep_blank_values=True):
                    query_tokens.extend(self._split_fragment(unquote(key.lower())))
                    query_tokens.extend(self._split_fragment(unquote(value.lower())))
                if query_tokens:
                    tokens.extend(query_tokens)
                else:
                    tokens.extend(self._split_fragment(unquote(parsed.query.lower())))
            if parsed.fragment:
                tokens.extend(self._split_fragment(unquote(parsed.fragment.lower())))
        except Exception:
            tokens.extend(self._split_fragment(raw.lower()))
        return " ".join(tokens)

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        # X 是 pandas Series 或 list of strings
        return X.apply(self.tokenize_url) if hasattr(X, 'apply') else [self.tokenize_url(u) for u in X]

# ========== 2. 加载数据，先划分再特征提取 ==========
data = pd.read_csv("data.csv")
X_raw = data["url"].fillna("").astype(str)
y = data["label"].astype(int)

X_train, X_test, y_train, y_test = train_test_split(
    X_raw, y, test_size=0.2, random_state=42, stratify=y  # 按标签分层采样，保持类别比例
)

# ========== 3. 构建 Pipeline ==========
pipeline = Pipeline([
    ('tokenizer', URLTokenizer()),
    ('tfidf', TfidfVectorizer(tokenizer=lambda x: x.split(), lowercase=False)),  # 用 lambda 确保按空格分割，不再做额外处理
    ('clf', LogisticRegression(max_iter=1000, class_weight='balanced'))
])

# 但更好的做法：URLTokenizer 直接输出字符串列表，而不是空格字符串。不过为了简化，我们用上述方式。

# ========== 4. 超参数搜索（交叉验证） ==========
param_grid = {
    'tfidf__max_df': [0.5, 0.75, 1.0],
    'clf__C': [0.01, 0.1, 1, 10]
}

# 使用 GridSearchCV，内部自动进行交叉验证，不会泄露测试集信息
grid_search = GridSearchCV(
    pipeline,
    param_grid,
    cv=5,            # 5 折交叉验证
    scoring='f1',    # 根据业务选择合适指标（如 f1, roc_auc）
    n_jobs=-1,
    verbose=1
)

grid_search.fit(X_train, y_train)

# 输出最佳参数
print("Best parameters:", grid_search.best_params_)
print("Best cross-validation score:", grid_search.best_score_)

# ========== 5. 在测试集上评估最终模型 ==========
best_model = grid_search.best_estimator_
y_pred = best_model.predict(X_test)
print(classification_report(y_test, y_pred))

# ========== 6. 保存模型 ==========
joblib.dump(best_model, 'url_detector_pipeline.pkl')

# ========== 7. 预测函数（加载模型） ==========
def predict_url(url, model_path='url_detector_pipeline.pkl'):
    model = joblib.load(model_path)
    proba = model.predict_proba([url])[0][1]
    label = 1 if proba >= 0.5 else 0
    return label, proba

if __name__ == "__main__":
    test_url = input("请输入要检测的 URL: ")
    label, proba = predict_url(test_url)
    print("预测结果:", "恶意" if label == 1 else "正常", "置信度:", proba)