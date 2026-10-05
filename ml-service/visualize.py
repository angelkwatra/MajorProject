import matplotlib.pyplot as plt
import seaborn as sns
import pandas as pd
import os

def generate_visualizations():
    print("Generating visualizations...")
    os.makedirs('notebooks', exist_ok=True)
    
    if not os.path.exists('data/test_activity.csv'):
        print("Test data not found. Please run evaluate.py first.")
        return
        
    df = pd.read_csv('data/test_activity.csv')
    
    # We know the first 200 are normal and next 50 are anomalies from our generation script
    df['is_anomaly_label'] = [0]*200 + [1]*50
    
    # 1. Data-transfer distribution
    plt.figure(figsize=(10, 6))
    sns.boxplot(x='is_anomaly_label', y='bytes_transferred', data=df)
    plt.title('Data Transfer Distribution: Normal (0) vs Anomalous (1)')
    plt.yscale('symlog')
    plt.savefig('notebooks/data_transfer_dist.png')
    plt.close()
    
    # 2. Object-access distribution
    plt.figure(figsize=(10, 6))
    sns.boxplot(x='is_anomaly_label', y='objects_accessed', data=df)
    plt.title('Object Access Distribution: Normal (0) vs Anomalous (1)')
    plt.yscale('symlog')
    plt.savefig('notebooks/object_access_dist.png')
    plt.close()
    
    # 3. Access-time distribution
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df['hour'] = df['timestamp'].dt.hour
    
    plt.figure(figsize=(10, 6))
    sns.histplot(data=df, x='hour', hue='is_anomaly_label', multiple='stack', bins=24)
    plt.title('Access Time Distribution (Hour of Day)')
    plt.savefig('notebooks/access_time_dist.png')
    plt.close()
    
    print("Visualizations saved to 'notebooks' directory.")

if __name__ == "__main__":
    generate_visualizations()
