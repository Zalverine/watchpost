using Microsoft.ML;
using Microsoft.ML.Data;
using Microsoft.ML.Trainers;

namespace Watchpost;

/// <summary>
/// Learns what normal minutes look like (k-means over window features) and scores a new minute by its distance
/// from the nearest normal cluster. The alert threshold is the 99.9th percentile distance of held-out normal traffic, plus a margin.
/// </summary>
public sealed class AnomalyModel
{
    sealed class Row { [VectorType(3)] public float[] Features { get; set; } = []; }
    sealed class Output { [ColumnName("Score")] public float[] Distances { get; set; } = []; }

    readonly PredictionEngine<Row, Output> engine;
    public double Threshold { get; }

    AnomalyModel(PredictionEngine<Row, Output> engine, double threshold) => (this.engine, Threshold) = (engine, threshold);

    public static AnomalyModel Train(IReadOnlyList<Features> normal, int minBurst = 15, int seed = 7)
    {
        var ml = new MLContext(seed);
        // Quiet minutes vastly outnumber busy ones and would hide them, so learn only from windows busy enough to be scored.
        var rows = normal.Where(f => f.Requests >= minBurst).Select(f => new Row { Features = f.Vector() }).ToList();
        if (rows.Count < 100) throw new InvalidOperationException($"Need at least 100 busy one-minute windows to train, got {rows.Count}.");
        var split = ml.Data.TrainTestSplit(ml.Data.LoadFromEnumerable(rows), 0.3, seed: seed);
        var model = ml.Transforms.NormalizeMeanVariance("Features", fixZero: false)
            .Append(ml.Clustering.Trainers.KMeans(new KMeansTrainer.Options { NumberOfClusters = 6, NumberOfThreads = 1 })).Fit(split.TrainSet);
        var held = ml.Data.CreateEnumerable<Output>(model.Transform(split.TestSet), false).Select(o => Math.Sqrt(o.Distances.Min())).Order().ToList();
        return new(ml.Model.CreatePredictionEngine<Row, Output>(model), held[(int)(held.Count * 0.999)] * 1.4);
    }

    public double Score(Features f) => Math.Sqrt(engine.Predict(new Row { Features = f.Vector() }).Distances.Min());
}
