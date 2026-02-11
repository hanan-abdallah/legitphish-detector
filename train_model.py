# train_model.py
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
import joblib

#Load dataset
data = pd.read_csv("legitphish.csv")


# Clean data: drop rows with missing ClassLabel
data = data.dropna(subset=["ClassLabel"])


# Features = all columns except URL and ClassLabel
X = data.drop(columns=["URL", "ClassLabel"])
y = data["ClassLabel"].astype(int)

#Train/test split
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

#Step 3: Train model
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

#Evaluate
y_pred = model.predict(X_test)
print(classification_report(y_test, y_pred))

#Save model
joblib.dump(model, "phishing_model.pkl")
print("Model saved as phishing_model.pkl")
